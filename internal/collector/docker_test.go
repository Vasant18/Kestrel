package collector

import (
	"context"
	"encoding/json"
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
			nodes, edges, err := NewDocker(daemon(t, []fake{tt.c})).Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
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
				if len(exposes) != 1 || !slices.Equal(model.Strings(exposes[0].Properties, model.PropPorts), tt.ports) {
					t.Errorf("edges = %+v", exposes)
				}
			} else if len(exposes) != 0 || nodes[0].ID == model.InternetID {
				t.Errorf("an unexposed container has a path from the network: %+v", exposes)
			}
		})
	}
}

func TestSharedNetworkInheritsExposure(t *testing.T) {
	nodes, edges, warnings, err := Gather(context.Background(), NewDocker(daemon(t, []fake{
		{id: hexID('a'), name: "front", ports: published("0.0.0.0", "80")},
		{id: hexID('b'), name: "sidecar", network: "container:" + hexID('a')},
		{id: hexID('c'), name: "second", network: "container:sidecar"},
		{id: hexID('d'), name: "quiet"},
		{id: hexID('e'), name: "quiet-sidecar", network: "container:" + hexID('d')},
		{id: hexID('f'), name: "orphan", network: "container:" + hexID('9')},
	})))
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[byte]bool{'a': true, 'b': true, 'c': true, 'd': false, 'e': false, 'f': false} {
		n := node(t, nodes, model.ContainerNodeID(hexID(id)))
		if got := model.Bool(n.Properties, model.PropExposed); got != want {
			t.Errorf("%s exposed = %v", n.Label, got)
		}
	}
	if len(edgesFrom(edges, model.InternetID, model.EdgeExposes)) != 3 {
		t.Error("expected three exposed containers")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "orphan") {
		t.Errorf("warnings = %v", warnings)
	}
}

func TestRoot(t *testing.T) {
	for user, want := range map[string]bool{
		"": true, "root": true, "0": true, "00": true, "0:0": true, "root:wheel": true, "0:1000": true,
		":1000": true, "1000": false, "1000:0": false, "nginx": false, "rootless": false, "10": false,
	} {
		if got := isRoot(user); got != want {
			t.Errorf("isRoot(%q) = %v", user, got)
		}
	}
}

func TestPrivileged(t *testing.T) {
	tests := []struct {
		flag bool
		caps []string
		want bool
	}{
		{true, nil, true},
		{false, nil, false},
		{false, []string{"NET_ADMIN"}, false},
		{false, []string{"SYS_ADMIN"}, true},
		{false, []string{"CAP_SYS_ADMIN"}, true},
		{false, []string{"all"}, true},
	}
	for _, tt := range tests {
		if got := privileged(tt.flag, tt.caps); got != tt.want {
			t.Errorf("privileged(%v, %v) = %v", tt.flag, tt.caps, got)
		}
	}
}

func TestSensitivePaths(t *testing.T) {
	tests := []struct {
		path string
		rw   bool
		want bool
	}{
		{"/", false, true},
		{"/etc", false, true},
		{"/etc/shadow", false, true},
		{"/etc/nginx/conf.d", true, true},
		{"/proc", true, true},
		{"/var", true, true},
		{"/var/lib", true, true},
		{"/var/lib/docker/volumes", true, true},
		{"/var/run", true, true},
		{"/var/run/docker.sock", false, true},
		{"/srv/alt/docker.sock", false, true},
		{"/run/containerd/containerd.sock", true, true},
		{"/tmp/podman.sock", true, true},
		{"/etc/localtime", false, false},
		{"/etc/localtime", true, true},
		{"/etc/timezone", false, false},
		{"/etc/resolv.conf", false, false},
		{"/var/log", true, false},
		{"/srv/data", true, false},
		{"/etcetera", true, false},
		{"/home/app/runbook", true, false},
	}
	for _, tt := range tests {
		if got := sensitiveReason(tt.path, tt.rw) != ""; got != tt.want {
			t.Errorf("sensitive(%q, rw=%v) = %v", tt.path, tt.rw, got)
		}
	}
}

func TestMountsAreJudgedPerContainer(t *testing.T) {
	nodes, edges, err := NewDocker(daemon(t, []fake{
		{id: hexID('a'), name: "a", mounts: []dockerapi.Mount{
			{Type: "bind", Source: "/etc/localtime", Destination: "/etc/localtime"},
			{Type: "volume", Source: "/var/lib/docker/volumes/x/_data", Destination: "/data", RW: true},
			{Type: "tmpfs", Destination: "/tmp"},
		}},
		{id: hexID('b'), name: "b", mounts: []dockerapi.Mount{{Type: "bind", Source: "/etc/./localtime/", Destination: "/x", RW: true}}},
	})).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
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

func TestSecretDetection(t *testing.T) {
	tests := []struct {
		name, value string
		want        bool
	}{
		{"AWS_SECRET_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE", true},
		{"DB_PASSWORD", "hunter2!", true},
		{"MYSQL_ROOT_PASSWD", "x1y2", true},
		{"DB_PASS", "correct-horse", true},
		{"MYSQL_PWD", "correct-horse", true},
		{"API_KEY", "abc123def", true},
		{"apikey", "abc123def", true},
		{"GITLAB_TOKEN", "glpat-zzz", true},
		{"SSH_PRIVATE_KEY", "c3NoLXJzYQ", true},
		{"GOOGLE_CREDENTIALS", `{"type":"service_account"}`, true},
		{"HARMLESS", "AKIAIOSFODNN7EXAMPLE", true},
		{"HARMLESS", "ghp_" + strings.Repeat("a", 36), true},
		{"HARMLESS", "-----BEGIN RSA PRIVATE KEY-----", true},
		{"DATABASE_URL", "postgres://app:s3cret@db:5432/app", true},
		{"HARMLESS", "sk-" + strings.Repeat("a", 30), true},
		{"PASSWORD_FILE", "AKIAIOSFODNN7EXAMPLE", true},
		{"DB_PASSWORD_FILE", "db-password", false},
		{"TOKEN_PATH", "tokens", false},
		{"PASSWORD", "", false},
		{"TOKENIZERS_PARALLELISM", "false", false},
		{"PASSWORD_MIN_LENGTH", "12", false},
		{"TOKEN_TTL", "1h30m", false},
		{"MYSQL_ROOT_PASSWORD", "12345678", true},
		{"DB_PASS", "90210", true},
		{"AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMIK7MDENGbPxRfiCYzzzz", true},
		{"APP_SECRET", "5m", true},
		{"MYSQL_ALLOW_EMPTY_PASSWORD", "yes", false},
		{"REQUIRE_PASSWORD", "1", false},
		{"DB_PASSWORD", "/run/secrets/db", false},
		{"SECRET_DIR", "/run/secrets/db", false},
		{"PWD", "somewhere", false},
		{"OLDPWD", "somewhere", false},
		{"PATH", "/usr/bin", false},
		{"COMPASS_MODE", "fast", false},
		{"DATABASE_URL", "postgres://db:5432/app", false},
		{"APP_NAME", "disk-" + strings.Repeat("a", 30), false},
	}
	for _, tt := range tests {
		if got := isSecret(tt.name, tt.value); got != tt.want {
			t.Errorf("isSecret(%q, %q) = %v", tt.name, tt.value, got)
		}
	}
	got := secretNames([]string{"B_TOKEN=zz9", "A_TOKEN=zz9", "C_TOKEN=zz9", "C_TOKEN=", "NOVALUE", "=x"})
	if !slices.Equal(got, []string{"A_TOKEN", "B_TOKEN"}) {
		t.Errorf("secretNames = %v", got)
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
	nodes, edges, warnings, err := Gather(context.Background(), NewTrivy(docker, TrivyOptions{Skip: true}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal([]any{nodes, edges, warnings})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		for _, part := range []string{v, "zq-plain", "zq-url-password", "zqzqzq", "IOSFODNN7"} {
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
	if _, _, _, err := Gather(context.Background(), NewDocker(client)); err == nil {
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
	_, edges, warnings, err := Gather(context.Background(), docker)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range edgesFrom(edges, model.ContainerNodeID(hexID('a')), model.EdgeMounts) {
		if !model.Bool(e.Properties, model.PropSensitive) {
			t.Errorf("%s is not sensitive", e.To)
		}
		got = append(got, e.To)
	}
	slices.Sort(got)
	want := []string{model.HostPathNodeID("/"), model.HostPathNodeID("/dev/sda1"), model.HostPathNodeID("/etc")}
	if !slices.Equal(got, want) || len(warnings) != 0 {
		t.Errorf("mounts = %v, want %v; warnings = %v", got, want, warnings)
	}

	// A volume that cannot be read is a gap, not an ordinary volume.
	docker = NewDocker(daemon(t, []fake{{id: hexID('a'), name: "web", mounts: []dockerapi.Mount{
		{Type: "volume", Name: "gone", Driver: "local", Destination: "/data"},
	}}}))
	_, _, warnings, err = Gather(context.Background(), docker)
	if err != nil {
		t.Fatal(err)
	}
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
	_, _, warnings, err := Gather(context.Background(), docker)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "whether hidden is reachable is unknown") {
		t.Errorf("warnings = %v", warnings)
	}
}
