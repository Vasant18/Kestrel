package sensor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

var (
	idA = strings.Repeat("a", 64)
	idB = strings.Repeat("b", 64)
)

func mkdir(t *testing.T, parts ...string) uint64 {
	t.Helper()
	dir := filepath.Join(parts...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(info.Sys().(*syscall.Stat_t).Ino)
}

func TestContainerIn(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", idA, idA},
		{"systemd scope", "docker-" + idA + ".scope", idA},
		{"containerd", "cri-containerd-" + idA + ".scope", idA},
		{"proc line", "0::/docker/" + idA + "\n", idA},
		{"too short", idA[:63], ""},
		{"too long", idA + "a", ""},
		{"not hex", strings.Repeat("g", 64), ""},
		{"other", "system.slice", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := containerIn(tt.in); got != tt.want {
				t.Errorf("containerIn(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestResolveFromTree(t *testing.T) {
	root := t.TempDir()
	host := mkdir(t, root, "system.slice")
	plain := mkdir(t, root, "docker", idA)
	nested := mkdir(t, root, "docker", idA, "payload")
	forged := mkdir(t, root, "docker", idA, idB)
	scoped := mkdir(t, root, "system.slice", "docker-"+idB+".scope")

	r := &resolver{cgroupRoot: root}
	tests := []struct {
		name   string
		cgroup uint64
		want   string
		wantOK bool
	}{
		{"host cgroup", host, "", true},
		{"container", plain, idA, true},
		{"subdirectory of a container", nested, idA, true},
		{"a container cannot name itself another", forged, idA, true},
		{"systemd scope", scoped, idB, true},
		{"unknown", 1, "", false},
		{"unknown again", 1, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok := r.resolve(tt.cgroup, 0)
			if id != tt.want || ok != tt.wantOK {
				t.Errorf("got %q %v, want %q %v", id, ok, tt.want, tt.wantOK)
			}
		})
	}

	later := mkdir(t, root, "docker", idB)
	if id, _ := r.resolve(later, 0); id != idB {
		t.Errorf("a container started after the first walk resolved to %q", id)
	}
	if got := r.visible([]string{idA, idB, strings.Repeat("c", 64)}); got != 2 {
		t.Errorf("visible = %d, want 2", got)
	}
}

func TestResolveFromProc(t *testing.T) {
	proc := t.TempDir()
	const pid = 77
	dir := filepath.Join(proc, strconv.Itoa(pid))
	mkdir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/docker/"+idA+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		useProc bool
		pid     uint32
		want    string
		wantOK  bool
	}{
		{"initial PID namespace", true, pid, idA, true},
		{"other PID namespace", false, pid, "", false},
		{"process gone", true, pid + 1, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &resolver{cgroupRoot: t.TempDir(), procRoot: proc, useProc: tt.useProc}
			id, ok := r.resolve(1, tt.pid)
			if id != tt.want || ok != tt.wantOK {
				t.Errorf("got %q %v, want %q %v", id, ok, tt.want, tt.wantOK)
			}
		})
	}

	r := &resolver{cgroupRoot: t.TempDir(), procRoot: proc, useProc: true}
	r.resolve(1, pid+1)
	if id, _ := r.resolve(1, pid); id != idA {
		t.Errorf("a vanished process was cached for its cgroup: got %q", id)
	}
}
