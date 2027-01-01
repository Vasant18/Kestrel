package sensor

// These tests load the real programs into the running kernel, so they need
// Linux, root and a Docker daemon whose containers this process can see. They
// kill processes in containers of their own. Run them only inside a disposable
// privileged Docker-in-Docker container that has the images alpine and
// debian:bookworm-slim:
//
//	CGO_ENABLED=0 GOOS=linux go test -c -o sensor.test ./internal/sensor/
//	docker cp sensor.test <container>:/it/sensor.test
//	docker exec <container> mount -t tracefs nodev /sys/kernel/tracing
//	docker exec -e KESTREL_SENSOR_LIVE=1 <container> /it/sensor.test -test.v -test.run Live

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

const helperVariable = "KESTREL_SENSOR_HELPER"

// TestMain also lets the test binary be the program that a container runs, for
// what a shell can not do.
func TestMain(m *testing.M) {
	if command := os.Getenv(helperVariable); command != "" {
		helper(strings.Fields(command))
		return
	}
	os.Exit(m.Run())
}

func helper(args []string) {
	switch args[0] {
	case "unix":
		if c, err := net.Dial("unix", args[1]); err == nil {
			c.Close()
		}
	case "udp6": // an IPv6 socket, also for an IPv4-mapped address
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
		if err != nil {
			os.Exit(2)
		}
		to := &syscall.SockaddrInet6{Port: 80}
		copy(to.Addr[:], net.ParseIP(args[1]).To16())
		_ = syscall.Connect(fd, to) // there is no network; the call is the point
	case "hold": // connects and stays
		if c, err := net.Dial("tcp", args[1]); err == nil {
			defer c.Close()
		}
		time.Sleep(30 * time.Second)
	}
}

func needLive(t *testing.T) {
	if os.Getenv("KESTREL_SENSOR_LIVE") == "" {
		t.Skip("set KESTREL_SENSOR_LIVE in a disposable privileged container")
	}
}

func TestLiveKernelFilter(t *testing.T) {
	needLive(t)
	set := ruleSet(t, `  - {id: F, severity: LOW, title: f, event: file, match_paths: ["/etc/shadow", "/root/.ssh/*",
      "/var/run/secrets/kubernetes.io/serviceaccount/token", "/run/kestrel-live.sock", "/home/*/.ssh/id_rsa", "/kestrel/done"]}
`)
	f, err := newFilter(set)
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := attach(f)
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.close()
	reader, err := ringbuf.NewReader(kernel.coll.Maps[sensorMapEvents])
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	long := strings.Repeat("k", 200)
	slashes := strings.Repeat("/", 80)
	passed := []string{
		"/etc/shadow", "/etc//shadow", "//etc/shadow", "/etc/./shadow", "/./etc/shadow", "/etc/.//./shadow",
		"/tmp/../etc/shadow", "/etc/x/..", "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../etc/shadow",
		slashes + "etc/shadow", "shadow", "./shadow", "../x/shadow", "a/b/token", "kestrel-live.sock",
		"/root/.ssh/id_rsa", "/root/.ssh/" + long,
		"/home/bob/.ssh/id_rsa", "/home/bob/.ssh//id_rsa", "/home/bob/../bob/x", "/home/id_rsa",
		"/var/run/secrets/xyz", // the first 16 bytes match; user space says no
	}
	dropped := []string{
		"/etc/shadow-", "/etc/shado", "/etc/passwd", "/root/.ssh", "/root/.sshx/a", "/x/etc/shadow", "/etc/.../shadow",
		"/a/..b/c", "/a/b../c", "/a/.b", "passwd", "shadows", "shadow/x", "x/..", "/var/run/secret", "/" + long,
		"/home/bob/app/index.js", "/home/bob/.ssh/id_rsa.pub", "/home/bob/.ssh/", "/home/" + long, "/homes/bob/id_rsa",
	}
	for _, p := range append(slices.Clone(passed), dropped...) {
		if file, err := os.Open(p); err == nil {
			file.Close()
		}
	}
	// A socket file is judged by the same paths; no connection is reported as
	// one, because no rule asks about connections.
	for _, to := range []struct{ network, address string }{
		{"unix", "/run/kestrel-live.sock"}, {"unix", "/run/other.sock"}, {"udp", "127.0.0.1:9"}} {
		if c, err := net.Dial(to.network, to.address); err == nil {
			c.Close()
		}
	}
	passed = append(passed, "/run/kestrel-live.sock")
	done, err := os.Open("/kestrel/done")
	if err == nil {
		done.Close()
	}

	reader.SetDeadline(time.Now().Add(10 * time.Second))
	var got []string
	var started uint64
	for {
		record, err := reader.Read()
		if err != nil {
			t.Fatalf("reading: %v (got %q)", err, got)
		}
		ev, err := decodeEvent(record.RawSample, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if int(ev.nsPID) != os.Getpid() {
			continue
		}
		if ev.Kind != model.EventFile {
			t.Errorf("event of kind %s", ev.Kind)
		}
		started = ev.start
		if ev.Filename == "/kestrel/done" {
			break
		}
		got = append(got, ev.Filename)
	}
	for _, p := range passed {
		if !slices.Contains(got, p) {
			t.Errorf("%q was filtered out", p)
		}
	}
	for _, p := range dropped {
		if slices.Contains(got, p) {
			t.Errorf("%q got through", p)
		}
	}
	// What a kill compares: the start time of the event and that of /proc.
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	_, ticks, err := parseStat(data)
	if err != nil || ticks != started/nanosPerTick || ticks == 0 {
		t.Errorf("start of the event %d ns, /proc says %d ticks (%v)", started, ticks, err)
	}
	if dropped, unreadable := kernel.lost(); dropped != 0 {
		t.Errorf("%d events lost, %d unreadable", dropped, unreadable)
	}
}

// liveStore keeps what the containers of this test did, and drops the rest at
// once: the programs see the whole kernel.
type liveStore struct {
	mine   map[string]string // container id -> name
	mu     sync.Mutex
	alerts []model.EnrichedAlert
}

func (s *liveStore) Latest(context.Context) (time.Time, []model.Node, []model.Edge, error) {
	var nodes []model.Node
	var edges []model.Edge
	machine := model.Node{ID: "machine:docker:m", Type: model.NodeMachine}
	for id := range s.mine {
		node := model.ContainerNodeID(id)
		nodes = append(nodes, model.Node{ID: node, Type: model.NodeContainer,
			Properties: map[string]any{model.PropIsRoot: true, model.PropCVEScan: model.CVEScanOK}})
		edges = append(edges, model.Edge{From: node, To: machine.ID, Type: model.EdgeCanEscape})
	}
	return time.Now(), append(nodes, machine), edges, nil
}

func (s *liveStore) SaveAlert(_ context.Context, a model.EnrichedAlert) error {
	_, ours := s.mine[a.Event.ContainerID]
	if !ours && !(a.Event.ContainerID == "" && strings.HasPrefix(a.Event.Filename, "/tmp/kestrel-outside/")) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return nil
}

func (s *liveStore) find(match func(model.EnrichedAlert) bool) (model.EnrichedAlert, bool) {
	for range 100 {
		s.mu.Lock()
		i := slices.IndexFunc(s.alerts, match)
		var a model.EnrichedAlert
		if i >= 0 {
			a = s.alerts[i]
		}
		s.mu.Unlock()
		if i >= 0 {
			return a, true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return model.EnrichedAlert{}, false
}

type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func docker(t *testing.T, args ...string) (output string, exit int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		return string(out), failed.ExitCode()
	}
	if err != nil {
		t.Fatalf("docker %v: %v: %s", args, err, out)
	}
	return string(out), 0
}

func TestLiveSensor(t *testing.T) {
	needLive(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := self[:strings.LastIndex(self, "/")]

	start := func(name, image string, extra ...string) string {
		t.Helper()
		docker(t, "rm", "-f", name)
		args := append([]string{"run", "-d", "--name", name, "--network", "none", "-v", dir + ":/it:ro"}, extra...)
		out, code := docker(t, append(args, image, "sleep", "600")...)
		if code != 0 {
			t.Fatalf("starting %s: %s", name, out)
		}
		t.Cleanup(func() { docker(t, "rm", "-f", name) })
		fields := strings.Fields(out)
		return fields[len(fields)-1]
	}
	alpine := start("kestrel-live-alpine", "alpine:latest", "-v", "/var/run/docker.sock:/var/run/docker.sock")
	debian := start("kestrel-live-debian", "debian:bookworm-slim")
	// Made before anything watches, so that the program that makes it is not
	// the first to open it.
	if out, code := docker(t, "exec", "kestrel-live-debian", "dash", "-c",
		"mkdir -p /tmp/kestrel-kill && : > /tmp/kestrel-kill/x"); code != 0 {
		t.Fatal(out)
	}

	set, err := rules.Parse([]byte(`extends: builtin
runtime_rules:
  - {id: KILL-EXEC, severity: HIGH, title: kill exec, match_binaries: [sleep]}
  - {id: KILL-FILE, severity: HIGH, title: kill file, event: file, match_paths: ["/tmp/kestrel-kill/*"]}
  - {id: KILL-CONN, severity: HIGH, title: kill connect, event: connect, match_ports: [4000]}
`))
	if err != nil {
		t.Fatal(err)
	}
	store := &liveStore{mine: map[string]string{alpine: "alpine", debian: "debian"}}
	log := &syncLog{}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() {
		finished <- Run(ctx, Options{Rules: set, Store: store, Log: log, ContainersOnly: true,
			KillRules: []string{"KILL-EXEC", "KILL-FILE", "KILL-CONN"}})
	}()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
		t.Logf("sensor log:\n%s", log)
		store.mu.Lock()
		defer store.mu.Unlock()
		for _, a := range store.alerts {
			t.Logf("%s %q action=%q radius=%v", a.RuleID, a.Message, a.Action, a.BlastRadius)
		}
	}()
	for i := 0; !strings.Contains(log.String(), "processes in containers"); i++ {
		select {
		case err := <-finished:
			finished <- nil // for the deferred wait
			t.Fatalf("watch ended: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if i > 100 {
			t.Fatalf("watch did not start: %s", log)
		}
	}

	alerted := func(rule, container string, more func(model.EnrichedAlert) bool) model.EnrichedAlert {
		t.Helper()
		a, ok := store.find(func(a model.EnrichedAlert) bool {
			return a.RuleID == rule && a.Event.ContainerID == container && (more == nil || more(a))
		})
		if !ok {
			t.Errorf("no %s alert from %s", rule, store.mine[container])
		}
		return a
	}
	file := func(name string) func(model.EnrichedAlert) bool {
		return func(a model.EnrichedAlert) bool { return a.Event.Filename == name }
	}
	to := func(address string) func(model.EnrichedAlert) bool {
		return func(a model.EnrichedAlert) bool { return a.Event.Address == address }
	}
	inside := func(container, command string, argv ...string) (string, int) {
		t.Helper()
		args := []string{"exec"}
		if command != "" {
			args = append(args, "-e", helperVariable+"="+command)
		}
		return docker(t, append(append(args, container), argv...)...)
	}
	helperIn := func(container, command string) int {
		t.Helper()
		_, code := inside(container, command, "/it/sensor.test")
		return code
	}

	// A shell, and a rule that was not named: it runs to its end.
	out, code := inside("kestrel-live-alpine", "", "sh", "-c",
		"i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done; echo alive")
	if code != 0 || !strings.Contains(out, "alive") {
		t.Errorf("a shell no rule was named for ended with %d: %s", code, out)
	}
	if a := alerted("RT-001", alpine, nil); a.Action != "" || a.Event.ContainerName != "kestrel-live-alpine" ||
		!slices.Contains(a.BlastRadius, TagEscapes) {
		t.Errorf("shell alert: action %q, name %q, radius %v", a.Action, a.Event.ContainerName, a.BlastRadius)
	}

	// Opened files.
	inside("kestrel-live-alpine", "", "cat", "/etc/shadow")
	alerted("RT-010", alpine, file("/etc/shadow"))
	inside("kestrel-live-debian", "", "dash", "-c", "cd /etc && cat shadow")
	alerted("RT-010", debian, file("shadow"))
	inside("kestrel-live-debian", "", "cat", "//etc/./gshadow", "/etc/passwd")
	alerted("RT-010", debian, file("//etc/./gshadow"))

	// Connections. There is no network: the attempt is what is seen.
	inside("kestrel-live-alpine", "", "wget", "-T", "1", "-q", "-O", "-", "http://169.254.169.254/latest/meta-data/")
	if a := alerted("RT-020", alpine, to("169.254.169.254")); a.Event.Port != 80 {
		t.Errorf("port %d", a.Event.Port)
	}
	helperIn("kestrel-live-debian", "udp6 ::ffff:169.254.169.254")
	alerted("RT-021", debian, to("169.254.169.254"))
	helperIn("kestrel-live-debian", "udp6 fd00:ec2::254")
	alerted("RT-021", debian, to("fd00:ec2::254"))
	inside("kestrel-live-debian", "", "bash", "-c", "exec 3<>/dev/tcp/203.0.113.9/4444")
	alerted("RT-023", debian, to("203.0.113.9"))
	helperIn("kestrel-live-alpine", "unix /var/run/docker.sock")
	alerted("RT-014", alpine, file("/var/run/docker.sock"))

	// A real kill for each kind of event.
	killed := func(rule, container, name string, command string, argv ...string) {
		t.Helper()
		began := time.Now()
		out, code := inside(name, command, argv...)
		if code != 137 || time.Since(began) > 15*time.Second {
			t.Errorf("%s: exit %d after %s, want it killed: %s", rule, code, time.Since(began), out)
		}
		if a := alerted(rule, container, nil); a.Action != ActionKilled {
			t.Errorf("%s: action %q", rule, a.Action)
		}
	}
	killed("KILL-EXEC", alpine, "kestrel-live-alpine", "", "sleep", "30")
	killed("KILL-FILE", debian, "kestrel-live-debian", "", "tail", "-f", "/tmp/kestrel-kill/x")
	killed("KILL-CONN", alpine, "kestrel-live-alpine", "hold 127.0.0.1:4000", "/it/sensor.test")

	// The same programs outside any container are reported when asked for, and
	// left alone. That needs a second sensor which does not only look at
	// containers.
	outside := &liveStore{mine: map[string]string{}}
	second, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	otherLog := &syncLog{}
	go func() {
		ended <- Run(second, Options{Rules: set, Store: outside, Log: otherLog, KillRules: []string{"KILL-EXEC"},
			ContainersOnly: false})
	}()
	defer func() {
		stop()
		<-ended
	}()
	for i := 0; !strings.Contains(otherLog.String(), "processes in containers") && i < 100; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if err := os.MkdirAll("/tmp/kestrel-outside", 0o700); err != nil {
		t.Fatal(err)
	}
	program := "/tmp/kestrel-outside/sleep"
	os.Remove(program)
	if err := os.Symlink("/bin/busybox", program); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	defer func() {
		_ = cmd.Process.Kill()
		<-exited
	}()
	a, ok := outside.find(func(a model.EnrichedAlert) bool { return a.RuleID == "KILL-EXEC" && a.Event.Filename == program })
	if !ok || a.Action != actionNotKilled+"the process is not in an identified container" {
		t.Errorf("outside a container: reported %v, action %q", ok, a.Action)
	}
	select {
	case <-exited:
		t.Error("a process outside any container was ended")
	case <-time.After(time.Second):
	}
}
