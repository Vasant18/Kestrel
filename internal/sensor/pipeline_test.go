package sensor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type memoryStore struct {
	alerts []model.EnrichedAlert
}

func (s *memoryStore) Latest(context.Context) (time.Time, []model.Node, []model.Edge, error) {
	return time.Unix(1, 0), []model.Node{{ID: model.ContainerNodeID(idA), Type: model.NodeContainer,
		Properties: map[string]any{model.PropIsRoot: true, model.PropCVEScan: model.CVEScanOK}}}, nil, nil
}

func (s *memoryStore) SaveAlert(_ context.Context, a model.EnrichedAlert) error {
	s.alerts = append(s.alerts, a)
	return nil
}

const (
	cgroupA = 10
	cgroupB = 11
	cgroupH = 12
)

func newPipeline(t *testing.T, containersOnly bool) (*pipeline, *memoryStore, *time.Time) {
	t.Helper()
	set, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{}
	enr := &enricher{store: store}
	if err := enr.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	p := &pipeline{
		rules:          set,
		containersOnly: containersOnly,
		resolve: func(cgroup uint64, _ uint32) (string, bool) {
			switch cgroup {
			case cgroupA:
				return idA, true
			case cgroupB:
				return idB, true
			case cgroupH:
				return "", true
			}
			return "", false
		},
		names: &names{lookup: func(_ context.Context, id string) (containerInfo, error) {
			if id == idA {
				return containerInfo{name: "web\x1b[31m"}, nil
			}
			return containerInfo{}, errors.New("gone")
		}},
		enricher: enr,
		counters: &counters{},
		log:      &logger{w: io.Discard},
		now:      func() time.Time { return now },
	}
	return p, store, &now
}

// event is a program start.
func event(cgroup uint64, filename string) kernelEvent {
	return kernelEvent{RuntimeEvent: model.RuntimeEvent{
		CgroupID: cgroup, Filename: filename, Comm: filename[strings.LastIndex(filename, "/")+1:]}}
}

func TestPipeline(t *testing.T) {
	tests := []struct {
		name           string
		containersOnly bool
		events         []kernelEvent
		wantContainers []string
		wantRadius     []string // of the first alert
		unidentified   uint64
		suppressed     uint64
	}{
		{name: "no rule", containersOnly: true, events: []kernelEvent{event(cgroupA, "/bin/ls")}},
		{
			name: "container", containersOnly: true,
			events:         []kernelEvent{event(cgroupA, "/bin/sh")},
			wantContainers: []string{idA}, wantRadius: []string{TagRoot},
		},
		{
			name: "container not in the scan", containersOnly: true,
			events:         []kernelEvent{event(cgroupB, "/bin/sh")},
			wantContainers: []string{idB}, wantRadius: []string{TagNotScanned},
		},
		{
			name: "host and unknown are left out", containersOnly: true,
			events:       []kernelEvent{event(cgroupH, "/bin/sh"), event(99, "/bin/sh")},
			unidentified: 1,
		},
		{
			name:           "host kept",
			events:         []kernelEvent{event(cgroupH, "/bin/sh")},
			wantContainers: []string{""}, wantRadius: []string{},
		},
		{
			name: "repeats", containersOnly: true,
			events: []kernelEvent{
				event(cgroupA, "/bin/sh"), event(cgroupA, "/bin/sh"),
				event(cgroupB, "/bin/sh"), event(cgroupA, "/bin/bash"),
			},
			wantContainers: []string{idA, idB, idA}, wantRadius: []string{TagRoot},
			suppressed: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, store, _ := newPipeline(t, tt.containersOnly)
			for _, ev := range tt.events {
				p.handle(context.Background(), ev)
			}
			if len(store.alerts) != len(tt.wantContainers) {
				t.Fatalf("got %d alerts, want %d", len(store.alerts), len(tt.wantContainers))
			}
			for i, a := range store.alerts {
				if a.Event.ContainerID != tt.wantContainers[i] {
					t.Errorf("alert %d container = %q, want %q", i, a.Event.ContainerID, tt.wantContainers[i])
				}
				if strings.ContainsRune(a.Message, '\x1b') {
					t.Errorf("control character in message %q", a.Message)
				}
			}
			if len(store.alerts) > 0 && strings.Join(store.alerts[0].BlastRadius, ",") != strings.Join(tt.wantRadius, ",") {
				t.Errorf("radius = %v, want %v", store.alerts[0].BlastRadius, tt.wantRadius)
			}
			if got := p.counters.unidentified.Load(); got != tt.unidentified {
				t.Errorf("unidentified = %d, want %d", got, tt.unidentified)
			}
			if got := p.counters.suppressed.Load(); got != tt.suppressed {
				t.Errorf("suppressed = %d, want %d", got, tt.suppressed)
			}
		})
	}
}

func TestRepeatWindowEnds(t *testing.T) {
	p, store, now := newPipeline(t, true)
	for _, step := range []time.Duration{0, 6 * time.Second, 5 * time.Second} {
		*now = now.Add(step)
		p.handle(context.Background(), event(cgroupA, "/bin/sh"))
	}
	if len(store.alerts) != 2 {
		t.Errorf("got %d alerts, want 2", len(store.alerts))
	}
}

type blockedNotifier struct{ release chan struct{} }

func (n blockedNotifier) SendFindings(context.Context, []model.Finding) error { return nil }

func (n blockedNotifier) SendAlert(context.Context, model.EnrichedAlert) error {
	<-n.release
	return nil
}

func TestSlowNotifierDoesNotStall(t *testing.T) {
	p, store, now := newPipeline(t, true)
	n := blockedNotifier{release: make(chan struct{})}
	s := startSender(n, p.counters, p.log)
	p.senders = []*sender{s}

	const events = queueLength + 20
	for range events {
		*now = now.Add(repeatWindow)
		p.handle(context.Background(), event(cgroupA, "/bin/sh"))
	}
	if len(store.alerts) != events {
		t.Errorf("saved %d alerts, want %d", len(store.alerts), events)
	}
	if p.counters.queueDropped.Load() == 0 {
		t.Error("no drop was counted")
	}
	if !strings.Contains(p.counters.summary(3, 0), "3 kernel events lost") {
		t.Errorf("summary = %q", p.counters.summary(3, 0))
	}
	close(n.release)
	s.close()
}

func TestStuckNotifierDoesNotStopShutdown(t *testing.T) {
	p, _, _ := newPipeline(t, true)
	n := blockedNotifier{release: make(chan struct{})}
	defer close(n.release)
	s := startSender(n, p.counters, p.log)
	s.drain = 10 * time.Millisecond
	s.queue <- model.EnrichedAlert{}
	closed := make(chan struct{})
	go func() { s.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not give up")
	}
}

func TestCanTrace(t *testing.T) {
	tests := []struct {
		name, status string
		want         bool
	}{
		{"root", "Name:\tk\nCapEff:\t000001ffffffffff\n", true},
		{"BPF and PERFMON", "CapEff:\t000000c000000000\n", true},
		{"BPF alone", "CapEff:\t0000008000000000\n", false},
		{"none", "CapEff:\t0000000000000000\n", false},
		{"no line", "Name:\tk\n", false},
		{"garbage", "CapEff:\tzz\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := canTrace(tt.status); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewNamesDoNotFloodAlerts(t *testing.T) {
	p, store, now := newPipeline(t, true)
	var log strings.Builder
	p.log = &logger{w: &log}
	start := func(cgroup uint64, file string) int {
		before := len(store.alerts)
		p.handle(context.Background(), event(cgroup, file))
		return len(store.alerts) - before
	}
	raised := 0
	for i := range 100 {
		raised += start(cgroupA, fmt.Sprintf("/tmp/%d/sh", i))
	}
	if raised != maxPerWindow || p.counters.limited.Load() != 100-maxPerWindow {
		t.Errorf("raised %d, limited %d", raised, p.counters.limited.Load())
	}
	if n := strings.Count(log.String(), "counted, not reported"); n != 1 {
		t.Errorf("the limit was logged %d times: %s", n, log.String())
	}
	if start(cgroupA, "/usr/bin/curl") != 1 {
		t.Error("another rule was held back")
	}
	if start(cgroupB, "/bin/sh") != 1 {
		t.Error("another container was held back")
	}
	*now = now.Add(rateWindow)
	if start(cgroupA, "/bin/sh") != 1 {
		t.Error("the limit did not end")
	}
}

func connectEvent(cgroup uint64, comm, address string, port uint16) kernelEvent {
	return kernelEvent{RuntimeEvent: model.RuntimeEvent{
		Kind: model.EventConnect, CgroupID: cgroup, Comm: comm, Address: address, Port: port}}
}

func fileEvent(cgroup uint64, comm, path string) kernelEvent {
	return kernelEvent{RuntimeEvent: model.RuntimeEvent{Kind: model.EventFile, CgroupID: cgroup, Comm: comm, Filename: path}}
}

func TestConnectAndFileAlerts(t *testing.T) {
	p, store, _ := newPipeline(t, true)
	socket := fileEvent(cgroupA, "curl", "/run/docker.sock")
	socket.socket = true
	for _, ev := range []kernelEvent{
		connectEvent(cgroupA, "curl", "169.254.169.254", 80),
		connectEvent(cgroupA, "curl", "169.254.169.254", 80), // a repeat
		connectEvent(cgroupA, "curl", "fd00:ec2::254", 80),   // another address
		fileEvent(cgroupA, "cat", "/etc/shadow"),
		fileEvent(cgroupA, "cat", "/etc/gshadow"), // another file of the same rule
		fileEvent(cgroupA, "cat", "/etc/shadow"),
		socket,
	} {
		p.handle(context.Background(), ev)
	}
	var got []string
	for _, a := range store.alerts {
		got = append(got, a.Message)
	}
	want := []string{
		"Cloud instance metadata asked by a shell or download tool: connection to 169.254.169.254:80 by curl in web?[31m",
		"Cloud instance metadata asked by a shell or download tool: connection to [fd00:ec2::254]:80 by curl in web?[31m",
		"Password hash file opened: /etc/shadow opened by cat in web?[31m",
		"Password hash file opened: /etc/gshadow opened by cat in web?[31m",
		"Container runtime socket used from a container: socket /run/docker.sock opened by curl in web?[31m",
	}
	if !slices.Equal(got, want) {
		t.Errorf("messages:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := p.counters.suppressed.Load(); n != 2 {
		t.Errorf("suppressed %d, want 2", n)
	}
}

func TestOwnEventsAreLeftOut(t *testing.T) {
	p, store, _ := newPipeline(t, false)
	p.self = 77
	ev := fileEvent(cgroupA, "kestrel", "/etc/shadow")
	ev.nsPID = 77
	p.handle(context.Background(), ev)
	if len(store.alerts) != 0 {
		t.Errorf("raised %d alerts about itself", len(store.alerts))
	}
}

func TestWorkloadNameWithoutDocker(t *testing.T) {
	p, store, _ := newPipeline(t, true)
	p.names = &names{}
	p.enricher.names = map[string]string{idA: "shop/api"}
	p.handle(context.Background(), event(cgroupA, "/bin/sh"))
	if len(store.alerts) != 1 || store.alerts[0].Event.ContainerName != "shop/api" {
		t.Errorf("alerts = %+v", store.alerts)
	}
}

// withKill names a rule of the pipeline and counts what would be signalled.
func withKill(t *testing.T, p *pipeline, ids ...string) func(cgroup uint64, file string) (kernelEvent, *fakeProcess) {
	w := newWorld(t)
	held := &fakeProcess{}
	p.killer = &killer{rules: map[string]bool{}, procRoot: w.proc, cgroupRoot: w.cgroup, selfPID: selfPID,
		open: func(int) (process, error) { return held, nil }}
	for _, id := range ids {
		p.killer.rules[id] = true
	}
	p.resolve = func(cgroup uint64, _ uint32) (string, bool) {
		switch cgroup {
		case w.cgroupID:
			return idA, true
		case cgroupH:
			return "", true
		}
		return "", false
	}
	return func(cgroup uint64, file string) (kernelEvent, *fakeProcess) {
		ev := event(cgroup, file)
		if cgroup == 0 {
			ev.CgroupID = w.cgroupID
		}
		ev.PID, ev.nsPID, ev.start = 4000, targetPID, startNS
		return ev, held
	}
}

func TestPipelineKills(t *testing.T) {
	p, store, now := newPipeline(t, false)
	start := withKill(t, p, "RT-001")
	run := func(cgroup uint64, file string) (signals int, action string) {
		ev, held := start(cgroup, file)
		before, alerts := held.killed, len(store.alerts)
		p.handle(context.Background(), ev)
		if len(store.alerts) > alerts {
			action = store.alerts[len(store.alerts)-1].Action
		}
		return held.killed - before, action
	}
	check := func(name string, cgroup uint64, file string, signals int, action string) {
		t.Helper()
		if s, a := run(cgroup, file); s != signals || a != action {
			t.Errorf("%s: %d signals and action %q, want %d and %q", name, s, a, signals, action)
		}
	}
	check("named rule", 0, "/bin/sh", 1, "killed")
	check("a repeat is killed although it is not reported", 0, "/bin/sh", 1, "")
	check("a rule that was not named", 0, "/usr/bin/curl", 0, "")
	check("outside a container", cgroupH, "/bin/sh", 0, "not killed: the process is not in an identified container")
	check("unknown cgroup", 99, "/bin/bash", 0, "not killed: the process is not in an identified container")
	for range 2 * maxPerWindow {
		*now = now.Add(repeatWindow / 100)
		run(0, "/bin/zsh")
	}
	if got := p.counters.killed.Load(); got != 2+2*maxPerWindow {
		t.Errorf("killed %d", got)
	}
	if got := p.counters.summary(0, 0); !strings.Contains(got, "processes killed") ||
		!strings.Contains(got, "2 processes that were to be killed and were not") {
		t.Errorf("summary = %q", got)
	}

	// The same program again, this time gone before it could be killed, and
	// then killed: each outcome is reported once.
	ev, held := start(0, "/bin/ash")
	for _, step := range []struct {
		err  error
		want string
	}{{errGone, "gone"}, {nil, "killed"}, {nil, ""}} {
		held.err = step.err
		before := len(store.alerts)
		*now = now.Add(time.Millisecond)
		p.counters = &counters{}
		p.rates = nil
		p.handle(context.Background(), ev)
		got := ""
		if len(store.alerts) > before {
			got = store.alerts[len(store.alerts)-1].Action
		}
		if got != step.want {
			t.Errorf("alert with action %q, want %q", got, step.want)
		}
	}

	// Without a rule named for it, nothing is ever signalled.
	p.killer.rules = map[string]bool{}
	check("no rules named", 0, "/bin/dash", 0, "")
}

func TestScheduledHealthchecksAreNotKilled(t *testing.T) {
	p, _, now := newPipeline(t, false)
	p.names = &names{lookup: func(context.Context, string) (containerInfo, error) {
		return containerInfo{name: "web", health: newHealthcheck([]string{"CMD-SHELL", "true"}, 30*time.Second)}, nil
	}}
	start := withKill(t, p, "RT-001")
	signals := func() int {
		ev, held := start(0, "/bin/sh")
		before := held.killed
		p.handle(context.Background(), ev)
		return held.killed - before
	}
	// The first cannot be told from any other shell.
	if signals() != 1 {
		t.Error("the first shell was left to run")
	}
	*now = now.Add(30 * time.Second)
	if signals() != 0 {
		t.Error("a start on the healthcheck's schedule was killed")
	}
	*now = now.Add(5 * time.Second)
	if signals() != 1 {
		t.Error("a shell between two healthchecks was left to run")
	}
}

type brokenNotifier struct{ blockedNotifier }

func (brokenNotifier) SendAlert(context.Context, model.EnrichedAlert) error {
	return errors.New("no\x1b[2J")
}

func TestSendErrorsAreCleaned(t *testing.T) {
	var b bytes.Buffer
	s := startSender(brokenNotifier{}, &counters{}, &logger{w: &b})
	s.queue <- model.EnrichedAlert{}
	s.close()
	if !strings.Contains(b.String(), "no?[2J") {
		t.Errorf("log = %q", b.String())
	}
}
