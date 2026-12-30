package sensor

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
)

const (
	maxCgroups  = 100_000
	maxMisses   = 10_000
	maxProcFile = 64 << 10
)

var idInName = regexp.MustCompile(`(?:^|[^0-9a-f])([0-9a-f]{64})(?:[^0-9a-f]|$)`)

func containerIn(s string) string {
	if m := idInName.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// resolver finds the container of a cgroup id, which on cgroup v2 is the inode
// of the cgroup's directory.
type resolver struct {
	cgroupRoot string
	procRoot   string
	useProc    bool // only when the kernel's PIDs are ours

	mu   sync.Mutex
	tree map[uint64]string // the last walk; "" is a cgroup outside any container
	// Answers for ids the walk did not find, so each costs one walk.
	missed map[uint64]answer
}

type answer struct {
	id string
	ok bool
}

// resolve returns the container id, "" for a process outside any container.
// ok is false when neither could be established.
func (r *resolver) resolve(cgroupID uint64, pid uint32) (id string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id, ok := r.tree[cgroupID]; ok {
		return id, true
	}
	if a, ok := r.missed[cgroupID]; ok {
		return a.id, a.ok
	}
	r.tree = r.walk()
	if id, ok := r.tree[cgroupID]; ok {
		return id, true
	}
	var a answer
	if r.useProc {
		a.id, a.ok = r.fromProc(pid)
		if !a.ok {
			// The process has gone; a later one in this cgroup may still be readable.
			return "", false
		}
	}
	if r.missed == nil || len(r.missed) >= maxMisses {
		r.missed = map[uint64]answer{}
	}
	r.missed[cgroupID] = a
	return a.id, a.ok
}

// visible reports how many of the containers have a cgroup directory here.
func (r *resolver) visible(containers []string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tree = r.walk()
	found := map[string]bool{}
	for _, id := range r.tree {
		found[id] = true
	}
	n := 0
	for _, c := range containers {
		if found[c] {
			n++
		}
	}
	return n
}

func (r *resolver) walk() map[uint64]string {
	tree := map[uint64]string{}
	var visit func(dir, owner string)
	visit = func(dir, owner string) {
		if len(tree) >= maxCgroups {
			return
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return // cgroups come and go while we look
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return
		}
		tree[uint64(st.Ino)] = owner
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			// The outermost id wins: a container can name the cgroups below
			// its own, and must not pass for another container.
			child := owner
			if child == "" {
				child = containerIn(e.Name())
			}
			visit(filepath.Join(dir, e.Name()), child)
		}
	}
	visit(r.cgroupRoot, "")
	return tree
}

func (r *resolver) fromProc(pid uint32) (string, bool) {
	f, err := os.Open(filepath.Join(r.procRoot, strconv.FormatUint(uint64(pid), 10), "cgroup"))
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProcFile))
	if err != nil || len(data) == 0 {
		return "", false
	}
	return containerIn(string(data)), true
}
