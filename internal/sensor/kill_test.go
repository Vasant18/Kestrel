package sensor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Vasant18/Kestrel/internal/rules"
)

type fakeProcess struct {
	killed, released int
	err              error
}

func (f *fakeProcess) kill() error {
	f.killed++
	return f.err
}

func (f *fakeProcess) release() { f.released++ }

const (
	targetPID = 500
	selfPID   = 99
	startNS   = 123_456_789_000_000 // 12345678 ticks and some
)

// world is a /proc and a cgroup tree with one process in container idA.
type world struct {
	t            *testing.T
	proc, cgroup string
	cgroupID     uint64
}

func (w *world) write(name, data string) {
	w.t.Helper()
	file := filepath.Join(w.proc, name)
	mkdir(w.t, filepath.Dir(file))
	if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) link(name, target string) {
	w.t.Helper()
	file := filepath.Join(w.proc, name)
	mkdir(w.t, filepath.Dir(file))
	os.Remove(file)
	if err := os.Symlink(target, file); err != nil {
		w.t.Fatal(err)
	}
}

func stat(state string, start uint64) string {
	// The name is the process's to choose, parentheses and spaces included.
	return fmt.Sprintf("500 (a) R 1 (b)) %s 1 500 500 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 %d 1000 100\n", state, start)
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, proc: t.TempDir(), cgroup: t.TempDir()}
	w.cgroupID = mkdir(t, w.cgroup, "docker", idA)
	w.link("self/ns/mnt", "mnt:[1]")
	w.link("1/ns/mnt", "mnt:[2]")
	w.link("500/ns/mnt", "mnt:[3]")
	w.write("500/stat", stat("S", startNS/nanosPerTick))
	w.write("500/cgroup", "0::/docker/"+idA+"\n")
	return w
}

func TestKill(t *testing.T) {
	event := func() kernelEvent {
		ev := kernelEvent{start: startNS, nsPID: targetPID}
		ev.PID = 4000
		return ev
	}
	tests := []struct {
		name      string
		container string
		change    func(w *world, ev *kernelEvent, k *killer)
		openErr   error
		killErr   error
		want      string
		signals   int
	}{
		{name: "a process of the event", container: idA, want: "killed", signals: 1},
		{name: "in a cgroup below its container", container: idA, want: "killed", signals: 1,
			change: func(w *world, ev *kernelEvent, _ *killer) {
				ev.CgroupID = mkdir(w.t, w.cgroup, "docker", idA, "inner")
				w.write("500/cgroup", "0::/docker/"+idA+"/inner\n")
			}},
		{name: "outside any container", container: "",
			want: "not killed: the process is not in an identified container"},
		{name: "Kestrel's own container", container: idA,
			change: func(_ *world, _ *kernelEvent, k *killer) { k.selfContainer = idA },
			want:   "not killed: it is in Kestrel's own container"},
		{name: "PID 1 of the host", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.PID = 1 },
			want:   "not killed: it is PID 1 of the host"},
		{name: "PID 1 where Kestrel is", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.nsPID = 1 },
			want:   "not killed: it is PID 1 of the host"},
		{name: "not visible from Kestrel", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.nsPID = 0 },
			want:   "not killed: Kestrel can not see the process in its PID namespace"},
		{name: "Kestrel itself", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.nsPID = selfPID },
			want:   "not killed: it is Kestrel itself"},
		{name: "no start time", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.start = 0 },
			want:   "not killed: the event does not say when the process started"},
		{name: "ended before it was opened", container: idA, openErr: errGone, want: "gone"},
		{name: "no pidfd", container: idA, openErr: errors.New("cannot open a pidfd"),
			want: "not killed: cannot open a pidfd"},
		{name: "the number passed to a newer process", container: idA, want: "gone",
			change: func(w *world, _ *kernelEvent, _ *killer) { w.write("500/stat", stat("S", startNS/nanosPerTick+1)) }},
		{name: "a zombie", container: idA, want: "gone",
			change: func(w *world, _ *kernelEvent, _ *killer) { w.write("500/stat", stat("Z", startNS/nanosPerTick)) }},
		{name: "no /proc entry", container: idA, want: "gone",
			change: func(w *world, _ *kernelEvent, _ *killer) { os.RemoveAll(filepath.Join(w.proc, "500")) }},
		{name: "a stat that can not be read", container: idA, want: "not killed: /proc stat is not as expected",
			change: func(w *world, _ *kernelEvent, _ *killer) { w.write("500/stat", "500 (x) S 1\n") }},
		{name: "the mounts of the host", container: idA,
			change: func(w *world, _ *kernelEvent, _ *killer) { w.link("500/ns/mnt", "mnt:[2]") },
			want:   "not killed: it shares the mounts of the host or of Kestrel"},
		{name: "the mounts of Kestrel", container: idA,
			change: func(w *world, _ *kernelEvent, _ *killer) { w.link("500/ns/mnt", "mnt:[1]") },
			want:   "not killed: it shares the mounts of the host or of Kestrel"},
		{name: "moved to another container", container: idA,
			change: func(w *world, _ *kernelEvent, _ *killer) { w.write("500/cgroup", "0::/docker/"+idB+"\n") },
			want:   "not killed: it is no longer in the container of the event"},
		{name: "another cgroup", container: idA,
			change: func(_ *world, ev *kernelEvent, _ *killer) { ev.CgroupID++ },
			want:   "not killed: its cgroup is not the one of the event"},
		{name: "a cgroup that is not there", container: idA,
			change: func(w *world, _ *kernelEvent, _ *killer) { w.write("500/cgroup", "0::/gone/"+idA+"\n") },
			want:   "not killed: its cgroup can not be read"},
		{name: "ended before the signal", container: idA, killErr: errGone, want: "gone", signals: 1},
		{name: "signal refused", container: idA, killErr: syscall.EPERM,
			want: "not killed: operation not permitted", signals: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			held := &fakeProcess{err: tt.killErr}
			ev := event()
			ev.CgroupID = w.cgroupID
			opened := 0
			k := &killer{procRoot: w.proc, cgroupRoot: w.cgroup, selfPID: selfPID,
				open: func(pid int) (process, error) {
					opened++
					if pid != int(ev.nsPID) {
						t.Errorf("opened %d", pid)
					}
					if tt.openErr != nil {
						return nil, tt.openErr
					}
					return held, nil
				}}
			if tt.change != nil {
				tt.change(w, &ev, k)
			}
			if got := k.kill(ev, tt.container); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if held.killed != tt.signals {
				t.Errorf("signalled %d times, want %d", held.killed, tt.signals)
			}
			if opened == 1 && tt.openErr == nil && held.released != 1 {
				t.Errorf("released %d times", held.released)
			}
		})
	}
}

// What is checked has to be what is signalled, so /proc is read only after the
// process is held: here it says something else until then.
func TestKillChecksAfterOpening(t *testing.T) {
	w := newWorld(t)
	held := &fakeProcess{}
	k := &killer{procRoot: w.proc, cgroupRoot: w.cgroup, selfPID: selfPID,
		open: func(int) (process, error) {
			w.write("500/stat", stat("S", 1))
			return held, nil
		}}
	ev := kernelEvent{start: startNS, nsPID: targetPID}
	ev.PID, ev.CgroupID = 4000, w.cgroupID
	if got := k.kill(ev, idA); got != ActionGone || held.killed != 0 {
		t.Errorf("got %q, signalled %d times", got, held.killed)
	}
}

func TestOnlyNamedRulesKill(t *testing.T) {
	k := &killer{rules: map[string]bool{"RT-001": true}}
	of := func(ids ...string) (out []rules.RuntimeRule) {
		for _, id := range ids {
			out = append(out, rules.RuntimeRule{ID: id})
		}
		return out
	}
	if !k.wants(of("RT-002", "RT-001")) || k.wants(of("RT-002", "RT-0011")) || k.wants(nil) {
		t.Error("wrong rules")
	}
}
