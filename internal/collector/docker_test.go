package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/dockerapi"
	"github.com/Vasant18/Kestrel/internal/model"
)

func hexID(c byte) string { return strings.Repeat(string(c), 64) }

type fake struct {
	id, name, image, user, network string
	env, capAdd                    []string
	privileged                     bool
	mounts                         []dockerapi.Mount
	ports                          map[string][]dockerapi.PortBinding
	labels                         map[string]string
}

// volumes are the volumes every fake daemon knows.
var volumes = map[string]map[string]string{
	"hostroot":  {"type": "none", "o": "rw,bind", "device": "/"},
	"recursive": {"type": "none", "o": "rbind", "device": "/etc"},
	"disk":      {"type": "ext4", "device": "/dev/sda1"},
	"plain":     nil,
	"nfs":       {"type": "nfs", "o": "addr=10.0.0.1", "device": ":/export"},
	"share":     {"type": "cifs", "o": "username=u", "device": "//server/share"},
	"tmp":       {"type": "tmpfs", "device": "tmpfs"},
}

// daemon serves the given containers the way Docker does. An id in broken is
// listed but cannot be inspected.
func daemon(t *testing.T, containers []fake, broken ...string) *dockerapi.Client {
	t.Helper()
	// Unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "kc")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" {
			json.NewEncoder(w).Encode(map[string]string{"ID": "engine-1", "Name": "build-host"})
			return
		}
		if r.URL.Path == "/containers/json" {
			var list []map[string]string
			for _, c := range containers {
				list = append(list, map[string]string{"Id": c.id})
			}
			for _, id := range broken {
				list = append(list, map[string]string{"Id": id})
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		if name, ok := strings.CutPrefix(r.URL.Path, "/volumes/"); ok {
			if options, ok := volumes[name]; ok {
				json.NewEncoder(w).Encode(map[string]any{"Options": options})
				return
			}
		}
		for _, c := range containers {
			if r.URL.Path != "/containers/"+c.id+"/json" {
				continue
			}
			json.NewEncoder(w).Encode(map[string]any{
				"Id": c.id, "Name": "/" + c.name, "Image": c.image,
				"Config":          map[string]any{"Image": c.name + ":1", "User": c.user, "Env": c.env, "Labels": c.labels},
				"HostConfig":      map[string]any{"Privileged": c.privileged, "CapAdd": c.capAdd, "NetworkMode": c.network},
				"Mounts":          c.mounts,
				"NetworkSettings": map[string]any{"Ports": c.ports},
			})
			return
		}
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	client, err := dockerapi.New("unix://" + sock)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func scan(t *testing.T, c model.Collector) *model.Scan {
	t.Helper()
	s, err := c.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func node(t *testing.T, nodes []model.Node, id string) model.Node {
	t.Helper()
	for _, n := range nodes {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("no node %s", id)
	return model.Node{}
}

func edgesFrom(edges []model.Edge, from string, kind model.EdgeType) []model.Edge {
	var out []model.Edge
	for _, e := range edges {
		if e.From == from && e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

func published(ip, port string) map[string][]dockerapi.PortBinding {
	return map[string][]dockerapi.PortBinding{"80/tcp": {{HostIP: ip, HostPort: port}}}
}

func TestPortsThatFollowEachOtherAreOneRange(t *testing.T) {
	ports := map[string][]dockerapi.PortBinding{}
	bind := func(container int, protocol, host string, at int) {
		key := fmt.Sprintf("%d/%s", container, protocol)
		ports[key] = append(ports[key], dockerapi.PortBinding{HostIP: host, HostPort: fmt.Sprint(at)})
	}
	for p := 10_000; p <= 15_000; p++ {
		bind(p, "udp", "0.0.0.0", p)
		bind(p, "udp", "::", p)
	}
	bind(80, "tcp", "0.0.0.0", 8080) // one after the other on the host only
	bind(90, "tcp", "0.0.0.0", 8081)
	bind(81, "tcp", "0.0.0.0", 9090) // on the container only
	bind(70, "tcp", "127.0.0.1", 7000)
	bind(71, "tcp", "127.0.0.1", 7001)
	bind(72, "tcp", "0.0.0.0", 7002)

	id := hexID('a')
	got := scan(t, NewDocker(daemon(t, []fake{{id: id, name: "sip", ports: ports}})))
	open := []string{"0.0.0.0:10000-15000->10000-15000/udp", "0.0.0.0:7002->72/tcp", "0.0.0.0:8080->80/tcp",
		"0.0.0.0:8081->90/tcp", "0.0.0.0:9090->81/tcp", "[::]:10000-15000->10000-15000/udp"}
	exposes := edgesFrom(got.Edges, model.InternetID, model.EdgeExposes)
	if len(exposes) != 1 || !slices.Equal(model.Strings(exposes[0].Properties, model.PropPorts), open) {
		t.Errorf("edges = %+v", exposes)
	}
	all := slices.Sorted(slices.Values(append(open, "127.0.0.1:7000-7001->70-71/tcp")))
	if got := model.Strings(node(t, got.Nodes, model.ContainerNodeID(id)).Properties, model.PropPublishedPorts); !slices.Equal(got, all) {
		t.Errorf("published = %q", got)
	}
}

func TestExposure(t *testing.T) {
	tests := []struct {
		name    string
		c       fake
		exposed bool
		ports   []string
		reason  string
	}{
		{"all addresses", fake{ports: published("0.0.0.0", "8081")}, true, []string{"0.0.0.0:8081->80/tcp"}, "published"},
		{"empty address", fake{ports: published("", "8081")}, true, []string{"0.0.0.0:8081->80/tcp"}, "published"},
		{"ipv6 all", fake{ports: published("::", "8081")}, true, []string{"[::]:8081->80/tcp"}, "published"},
		{"lan address", fake{ports: published("192.168.1.5", "8081")}, true, []string{"192.168.1.5:8081->80/tcp"}, "published"},
		{"unreadable address", fake{ports: published("somewhere", "1")}, true, []string{"somewhere:1->80/tcp"}, "published"},
		{"loopback", fake{ports: published("127.0.0.1", "8081")}, false, nil, ""},
		{"other loopback", fake{ports: published("127.0.0.5", "8081")}, false, nil, ""},
		{"ipv6 loopback", fake{ports: published("::1", "8081")}, false, nil, ""},
		{"not published", fake{ports: map[string][]dockerapi.PortBinding{"80/tcp": nil}}, false, nil, ""},
		{"host network", fake{network: "host"}, true, nil, "host network"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.c.id, tt.c.name = hexID('a'), "web"
			got := scan(t, NewDocker(daemon(t, []fake{tt.c})))
			nodes, edges := got.Nodes, got.Edges
			n := node(t, nodes, model.ContainerNodeID(tt.c.id))
			if got := model.Bool(n.Properties, model.PropExposed); got != tt.exposed {
				t.Errorf("exposed = %v", got)
			}
			if got := model.String(n.Properties, model.PropExposureReason); !strings.HasPrefix(got, tt.reason) {
				t.Errorf("reason = %q", got)
			}
			exposes := edgesFrom(edges, model.InternetID, model.EdgeExposes)
			if tt.exposed {
				node(t, nodes, model.InternetID)
				if len(exposes) != 1 || !slices.Equal(model.Strings(exposes[0].Properties, model.PropPorts), tt.ports) ||
					model.String(exposes[0].Properties, model.PropScope) != model.ScopeNetwork {
					t.Errorf("edges = %+v", exposes)
				}
			} else if len(exposes) != 0 || slices.ContainsFunc(nodes, func(n model.Node) bool { return n.ID == model.InternetID }) {
				t.Errorf("an unexposed container has a path from the network: %+v", exposes)
			}
		})
	}
}

func TestSharedNetworkInheritsExposure(t *testing.T) {
	got := scan(t, NewDocker(daemon(t, []fake{
		{id: hexID('a'), name: "front", ports: published("0.0.0.0", "80")},
		{id: hexID('b'), name: "sidecar", network: "container:" + hexID('a')},
		{id: hexID('c'), name: "second", network: "container:sidecar"},
		{id: hexID('d'), name: "quiet"},
		{id: hexID('e'), name: "quiet-sidecar", network: "container:" + hexID('d')},
		{id: hexID('f'), name: "orphan", network: "container:" + hexID('9')},
	})))
	nodes, edges, warnings := got.Nodes, got.Edges, got.Warnings
	for id, want := range map[byte]bool{'a': true, 'b': true, 'c': true, 'd': false, 'e': false} {
		n := node(t, nodes, model.ContainerNodeID(hexID(id)))
		if got, known := model.KnownBool(n.Properties, model.PropExposed); got != want || !known {
			t.Errorf("%s exposed = %v, known = %v", n.Label, got, known)
		}
	}
	// Not listed is not the same as not reachable.
	orphan := node(t, nodes, model.ContainerNodeID(hexID('f')))
	if _, known := model.KnownBool(orphan.Properties, model.PropExposed); known {
		t.Error("the exposure of orphan is given as known")
	}
	if len(edgesFrom(edges, model.InternetID, model.EdgeExposes)) != 3 {
		t.Error("expected three exposed containers")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "orphan") {
		t.Errorf("warnings = %v", warnings)
	}
}

func TestMountsAreJudgedPerContainer(t *testing.T) {
	got := scan(t, NewDocker(daemon(t, []fake{
		{id: hexID('a'), name: "a", mounts: []dockerapi.Mount{
			{Type: "bind", Source: "/etc/localtime", Destination: "/etc/localtime"},
			{Type: "volume", Source: "/var/lib/docker/volumes/x/_data", Destination: "/data", RW: true},
			{Type: "tmpfs", Destination: "/tmp"},
		}},
		{id: hexID('b'), name: "b", mounts: []dockerapi.Mount{{Type: "bind", Source: "/etc/./localtime/", Destination: "/x", RW: true}}},
	})))
	nodes, edges := got.Nodes, got.Edges
	a := edgesFrom(edges, model.ContainerNodeID(hexID('a')), model.EdgeMounts)
	b := edgesFrom(edges, model.ContainerNodeID(hexID('b')), model.EdgeMounts)
	if len(a) != 1 || len(b) != 1 || a[0].To != b[0].To {
		t.Fatalf("edges a = %+v, b = %+v", a, b)
	}
	if model.Bool(a[0].Properties, model.PropSensitive) || !model.Bool(b[0].Properties, model.PropSensitive) {
		t.Error("sensitivity is not per mount")
	}
	if !model.Bool(node(t, nodes, a[0].To).Properties, model.PropSensitive) {
		t.Error("the path node is not marked sensitive")
	}
	if model.String(b[0].Properties, model.PropTarget) != "/x" || !model.Bool(b[0].Properties, model.PropReadWrite) {
		t.Errorf("edge = %+v", b[0])
	}
}

func TestNoEnvValueLeaves(t *testing.T) {
	values := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"zq-plain-password-zq",
		"postgres://app:zq-url-password-zq@db/app",
		"ghp_zqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzq",
		"zq-ordinary-setting-zq",
	}
	docker := NewDocker(daemon(t, []fake{{
		id: hexID('a'), name: "web", image: "sha256:" + hexID('1'), ports: published("", "80"),
		env: []string{"AWS_SECRET_ACCESS_KEY=" + values[0], "DB_PASSWORD=" + values[1], "DATABASE_URL=" + values[2], "X=" + values[3], "MODE=" + values[4]},
	}}, hexID('b')))
	got := scan(t, NewTrivy(docker, TrivyOptions{Skip: true}))
	nodes, edges, warnings := got.Nodes, got.Edges, got.Warnings
	out, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		for _, part := range []string{v, "zq-plain", "zq-url-password", "zqzqzq"} {
			if v == values[0] {
				continue // the public half of a key; see below
			}
			if strings.Contains(string(out), part) {
				t.Fatalf("a value left the collector: %s in %s", part, out)
			}
		}
	}
	secrets := edgesFrom(edges, model.ContainerNodeID(hexID('a')), model.EdgeHasSecret)
	if len(secrets) != 4 {
		t.Errorf("secret edges = %d", len(secrets))
	}
	n := node(t, nodes, model.SecretNodeID(hexID('a'), "DB_PASSWORD"))
	if n.Label != "DB_PASSWORD" || len(n.Properties) != 1 {
		t.Errorf("secret node = %+v", n)
	}
	// An access key id is not secret, and it says whose key was found.
	key := node(t, nodes, model.SecretNodeID(hexID('a'), "AWS_SECRET_ACCESS_KEY"))
	if model.String(key.Properties, model.PropKeyID) != values[0] || strings.Count(string(out), values[0]) != 1 {
		t.Errorf("key id = %+v", key)
	}
	// The container that could not be inspected is reported, not dropped.
	if len(warnings) != 1 || !strings.Contains(warnings[0], "bbbbbbbbbbbb") {
		t.Errorf("warnings = %v", warnings)
	}
}

func TestDockerUnreachable(t *testing.T) {
	client, err := dockerapi.New("unix:///nonexistent/kestrel.sock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDocker(client).Scan(context.Background()); err == nil {
		t.Error("no error without a Docker daemon")
	}
}

func TestVolumesThatMountTheHost(t *testing.T) {
	var mounts []dockerapi.Mount
	for name := range volumes {
		mounts = append(mounts, dockerapi.Mount{Type: "volume", Name: name, Driver: "local",
			Source: "/var/lib/docker/volumes/" + name + "/_data", Destination: "/v/" + name, RW: true})
	}
	docker := NewDocker(daemon(t, []fake{{id: hexID('a'), name: "web", mounts: mounts}}))
	found := scan(t, docker)
	edges, warnings := found.Edges, found.Warnings
	host := found.Source.ID
	var got []string
	for _, e := range edgesFrom(edges, model.ContainerNodeID(hexID('a')), model.EdgeMounts) {
		if !model.Bool(e.Properties, model.PropSensitive) {
			t.Errorf("%s is not sensitive", e.To)
		}
		got = append(got, e.To)
	}
	slices.Sort(got)
	want := []string{model.HostPathNodeID(host, "/"), model.HostPathNodeID(host, "/dev/sda1"), model.HostPathNodeID(host, "/etc")}
	if !slices.Equal(got, want) || len(warnings) != 0 {
		t.Errorf("mounts = %v, want %v; warnings = %v", got, want, warnings)
	}

	// A volume that cannot be read is a gap, not an ordinary volume.
	docker = NewDocker(daemon(t, []fake{{id: hexID('a'), name: "web", mounts: []dockerapi.Mount{
		{Type: "volume", Name: "gone", Driver: "local", Destination: "/data"},
	}}}))
	warnings = scan(t, docker).Warnings
	if len(warnings) != 1 || !strings.Contains(warnings[0], "what web mounts at /data is unknown") {
		t.Errorf("warnings = %v", warnings)
	}
}

func TestSwarmExposureIsUnknown(t *testing.T) {
	swarm := map[string]string{"com.docker.swarm.service.id": "x"}
	docker := NewDocker(daemon(t, []fake{
		{id: hexID('a'), name: "hidden", labels: swarm, ports: map[string][]dockerapi.PortBinding{"80/tcp": nil}},
		{id: hexID('b'), name: "seen", labels: swarm, ports: published("", "80")},
		{id: hexID('c'), name: "alone"},
	}))
	got := scan(t, docker)
	warnings := got.Warnings
	if len(warnings) != 1 || !strings.Contains(warnings[0], "whether hidden is reachable is unknown") {
		t.Errorf("warnings = %v", warnings)
	}
	hidden := node(t, got.Nodes, model.ContainerNodeID(hexID('a')))
	if _, known := model.KnownBool(hidden.Properties, model.PropExposed); known {
		t.Error("the exposure of hidden is given as known")
	}
}

func TestOneMachineHasOneID(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machine-id")
	docker := NewDocker(daemon(t, []fake{{id: hexID('a'), name: "web"}}))
	docker.machineID = file

	// Without the file the engine's id is used.
	fromEngine := scan(t, docker)
	if fromEngine.Source.Kind != model.SourceDocker || fromEngine.Source.Label != "build-host" || strings.Contains(fromEngine.Source.ID, "engine-1") {
		t.Errorf("source = %+v", fromEngine.Source)
	}
	if err := os.WriteFile(file, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := scan(t, docker)
	if got.Source.ID == fromEngine.Source.ID || strings.Contains(got.Source.ID, "0123456789") {
		t.Errorf("source = %+v", got.Source)
	}
	machine := machineNodeID(got.Source.ID)
	node(t, got.Nodes, machine)
	if on := edgesFrom(got.Edges, model.ContainerNodeID(hexID('a')), model.EdgeRunsOn); len(on) != 1 || on[0].To != machine {
		t.Errorf("runs on %+v", on)
	}
	for _, empty := range []string{"", "\n", "uninitialized\n"} {
		os.WriteFile(file, []byte(empty), 0o600)
		if id := hostID(file); id != "" {
			t.Errorf("hostID(%q) = %q", empty, id)
		}
	}
}
