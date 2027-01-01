package sensor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Vasant18/Kestrel/internal/rules"
)

// What Kestrel did with a process, in EnrichedAlert.Action. Anything else is
// why it did nothing.
const (
	ActionKilled    = "killed"
	ActionGone      = "gone" // the process of the event had already ended
	actionNotKilled = "not killed: "
)

// /proc counts start times in ticks of a hundredth of a second.
const nanosPerTick = 10_000_000

var errGone = errors.New("the process has ended")

// process is one process held open, so that its number can not pass to another
// one before the signal.
type process interface {
	kill() error
	release()
}

type pidfd struct{ p *os.Process }

// openProcess holds a process by a pidfd. It never falls back to the number
// alone.
func openProcess(pid int) (process, error) {
	p, err := os.FindProcess(pid)
	if err != nil {
		return nil, err
	}
	if err := p.WithHandle(func(uintptr) {}); err != nil {
		p.Release()
		if errors.Is(err, os.ErrProcessDone) {
			return nil, errGone
		}
		return nil, fmt.Errorf("cannot open a pidfd: %w", err)
	}
	return pidfd{p}, nil
}

func (f pidfd) kill() error {
	err := f.p.Signal(syscall.SIGKILL)
	if errors.Is(err, os.ErrProcessDone) {
		return errGone
	}
	return err
}

func (f pidfd) release() { f.p.Release() }

// killer ends processes that matched a rule named for it.
type killer struct {
	rules         map[string]bool
	procRoot      string
	cgroupRoot    string
	selfPID       uint32
	selfContainer string // "" when Kestrel is in none that it can name
	open          func(pid int) (process, error)
}

// wants reports whether one of the matched rules was named.
func (k *killer) wants(matched []rules.RuntimeRule) bool {
	return slices.ContainsFunc(matched, func(r rules.RuntimeRule) bool { return k.rules[r.ID] })
}

// kill ends the process of an event when it is in a container and is still that
// process. It returns what was done.
func (k *killer) kill(ev kernelEvent, container string) string {
	refuse := func(why string) string { return actionNotKilled + why }
	switch {
	case container == "":
		return refuse("the process is not in an identified container")
	case container == k.selfContainer:
		return refuse("it is in Kestrel's own container")
	case ev.PID == 1 || ev.nsPID == 1:
		return refuse("it is PID 1 of the host")
	case ev.nsPID == 0:
		return refuse("Kestrel can not see the process in its PID namespace")
	case ev.nsPID == k.selfPID:
		return refuse("it is Kestrel itself")
	case ev.start == 0:
		return refuse("the event does not say when the process started")
	}

	// Held first and checked after: what is checked is then what is signalled.
	held, err := k.open(int(ev.nsPID))
	if errors.Is(err, errGone) {
		return ActionGone
	}
	if err != nil {
		return refuse(clean(err))
	}
	defer held.release()

	why, err := k.check(ev, container)
	switch {
	case errors.Is(err, errGone), errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ESRCH):
		return ActionGone
	case err != nil:
		return refuse(clean(err))
	case why != "":
		return refuse(why)
	}

	switch err := held.kill(); {
	case errors.Is(err, errGone):
		return ActionGone
	case err != nil:
		return refuse(clean(err))
	}
	return ActionKilled
}

// check compares what /proc says now with the event. why is set when the
// process must be left alone.
func (k *killer) check(ev kernelEvent, container string) (why string, err error) {
	pid := strconv.FormatUint(uint64(ev.nsPID), 10)

	stat, err := k.read(pid, "stat")
	if err != nil {
		return "", err
	}
	state, start, err := parseStat(stat)
	if err != nil {
		return "", err
	}
	// Another start time means the number has passed to another process.
	if state == 'Z' || state == 'X' || start != ev.start/nanosPerTick {
		return "", errGone
	}

	// Kestrel's own container, and the host, are told by their mounts even when
	// their cgroups can not be.
	mounts, err := os.Readlink(filepath.Join(k.procRoot, pid, "ns", "mnt"))
	if err != nil {
		return "", err
	}
	for _, other := range []string{"self", "1"} {
		theirs, err := os.Readlink(filepath.Join(k.procRoot, other, "ns", "mnt"))
		if err != nil {
			return "", fmt.Errorf("cannot compare namespaces: %w", err)
		}
		if theirs == mounts {
			return "it shares the mounts of the host or of Kestrel", nil
		}
	}

	data, err := k.read(pid, "cgroup")
	if err != nil {
		return "", err
	}
	group, ok := unifiedCgroup(data)
	if !ok || containerIn(group) != container {
		return "it is no longer in the container of the event", nil
	}
	info, err := os.Stat(filepath.Join(k.cgroupRoot, path.Clean("/"+group)))
	if err != nil {
		return "its cgroup can not be read", nil
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || uint64(st.Ino) != ev.CgroupID {
		return "its cgroup is not the one of the event", nil
	}
	return "", nil
}

func (k *killer) read(pid, file string) ([]byte, error) {
	f, err := os.Open(filepath.Join(k.procRoot, pid, file))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxProcFile))
}

// parseStat reads the state and the start time of /proc/<pid>/stat. The name
// before them is in parentheses and may hold anything, so they are counted from
// the last one.
func parseStat(data []byte) (state byte, start uint64, err error) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return 0, 0, errors.New("/proc stat is not as expected")
	}
	fields := strings.Fields(string(data[end+1:]))
	const startTime = 19 // the 22nd field of the file
	if len(fields) <= startTime || len(fields[0]) != 1 {
		return 0, 0, errors.New("/proc stat is not as expected")
	}
	start, err = strconv.ParseUint(fields[startTime], 10, 64)
	if err != nil {
		return 0, 0, errors.New("/proc stat has no start time")
	}
	return fields[0][0], start, nil
}

// unifiedCgroup is the path of the cgroup v2 line of /proc/<pid>/cgroup.
func unifiedCgroup(data []byte) (string, bool) {
	for line := range strings.Lines(string(data)) {
		if p, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "0::"); ok {
			return p, true
		}
	}
	return "", false
}
