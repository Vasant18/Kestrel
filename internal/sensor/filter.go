package sensor

import (
	"bytes"
	"cmp"
	"fmt"
	"path"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

const (
	pathKeySize = 16
	maxPathKeys = 1024 // the size of the kernel maps
)

// Values of the prefixes map in bpf/sensor.c.
const (
	pass       uint8 = 1 // any path that starts so
	passByName uint8 = 2 // only when its last part is in names as well
)

// pathKey is struct path_key in bpf/sensor.c: the first bits of a path.
type pathKey struct {
	Bits uint32
	Data [pathKeySize]byte
}

// filter is what the loaded rules ask of the kernel: which programs to attach
// and which opened files to pass on.
type filter struct {
	exec, connect, file bool
	sockets             bool // a file rule can be about a socket file
	prefixes            map[pathKey]uint8
	names               [][pathKeySize]byte
}

func newFilter(set *rules.Set) (filter, error) {
	f := filter{prefixes: map[pathKey]uint8{}}
	for _, r := range set.Runtime {
		switch cmp.Or(r.Event, model.EventExec) {
		case model.EventExec:
			f.exec = true
		case model.EventConnect:
			f.connect = true
		case model.EventFile:
			f.file = true
			for _, pattern := range r.MatchPaths {
				if err := f.add(pattern); err != nil {
					return filter{}, fmt.Errorf("watch: rule %s: %w", r.ID, err)
				}
			}
		}
	}
	if len(f.prefixes) > maxPathKeys || len(f.names) > maxPathKeys {
		return filter{}, fmt.Errorf("watch: the file rules name more than %d paths", maxPathKeys)
	}
	// The kernel looks at the longest start that fits, which must not be
	// stricter than a shorter one.
	for long, value := range f.prefixes {
		for short, other := range f.prefixes {
			if value == passByName && other == pass && short.Bits < long.Bits &&
				bytes.HasPrefix(long.Data[:], short.Data[:short.Bits/8]) {
				f.prefixes[long] = pass
			}
		}
	}
	return f, nil
}

// add puts one path pattern in the filter. A pattern that would let every file
// through is refused: a busy machine opens far more files than can be judged.
// For the same reason a pattern with * as a directory, such as
// /home/*/.ssh/id_rsa, is also compared by its last part: whole applications
// live below /home.
func (f *filter) add(pattern string) error {
	fixed, _, wild := strings.Cut(pattern, "*")
	last := path.Base(pattern)
	named := !strings.Contains(last, "*")
	switch {
	case !strings.HasPrefix(fixed, "/"):
		return fmt.Errorf("match_paths %q: not an absolute path", pattern)
	case wild && strings.Count(fixed, "/") < 2:
		return fmt.Errorf("match_paths %q: names no directory, so it would report every file that is opened; "+
			"give at least one directory, such as /etc/*", pattern)
	case !wild && fixed == "/":
		return fmt.Errorf("match_paths %q: is not a file", pattern)
	}
	start := fixed
	if !wild {
		start += "\x00" // the whole path, so that /etc/shadow is not /etc/shadow-
	}
	var key pathKey
	key.Bits = uint32(8 * copy(key.Data[:], start))
	value := pass
	if wild && named {
		value = passByName
	}
	if f.prefixes[key] != pass {
		f.prefixes[key] = value
	}

	// A file opened by a relative name is matched by its last part.
	if named {
		var name [pathKeySize]byte
		copy(name[:], last)
		f.names = append(f.names, name)
	}
	if strings.HasSuffix(strings.TrimSuffix(pattern, "*"), ".sock") || strings.HasPrefix(fixed, "/run/") || strings.HasPrefix(fixed, "/var/run/") {
		f.sockets = true
	}
	return nil
}

// The programs of bpf/sensor.c.
const (
	progExec    = "trace_exec"
	progConnect = "trace_connect"
	progOpenat  = "trace_openat"
	progOpen    = "trace_open"
)

type hook struct{ group, name, program string }

// hooks lists what the rules need attached, and nothing else.
func hooks(f filter, arch string) []hook {
	var out []hook
	if f.exec {
		out = append(out, hook{"sched", "sched_process_exec", progExec})
	}
	if f.connect || f.sockets {
		out = append(out, hook{"syscalls", "sys_enter_connect", progConnect})
	}
	if f.file {
		out = append(out,
			hook{"syscalls", "sys_enter_openat", progOpenat},
			hook{"syscalls", "sys_enter_openat2", progOpenat})
		// Newer architectures have no open call of their own.
		if arch == "amd64" || arch == "386" || arch == "arm" {
			out = append(out, hook{"syscalls", "sys_enter_open", progOpen})
		}
	}
	return out
}
