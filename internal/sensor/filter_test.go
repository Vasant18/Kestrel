package sensor

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/rules"
)

func ruleSet(t *testing.T, yaml string) *rules.Set {
	t.Helper()
	set, err := rules.Parse([]byte("runtime_rules:\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func fileRule(t *testing.T, pattern string) *rules.Set {
	return ruleSet(t, `  - {id: F, severity: LOW, title: f, event: file, match_paths: ["`+pattern+`"]}`+"\n")
}

func key(start string) pathKey {
	var k pathKey
	k.Bits = uint32(8 * copy(k.Data[:], start))
	return k
}

func name(s string) (n [pathKeySize]byte) {
	copy(n[:], s)
	return n
}

func TestFilterKeys(t *testing.T) {
	tests := []struct {
		pattern string
		prefix  pathKey
		value   uint8
		names   [][pathKeySize]byte
		sockets bool
	}{
		// The NUL keeps /etc/shadow- out.
		{"/etc/shadow", key("/etc/shadow\x00"), pass, [][pathKeySize]byte{name("shadow")}, false},
		{"/root/.ssh/*", key("/root/.ssh/"), pass, nil, false},
		{"/root/.ssh/id_*", key("/root/.ssh/id_"), pass, nil, false},
		// Only the first 16 bytes are compared in the kernel.
		{"/var/run/secrets/kubernetes.io/serviceaccount/token", key("/var/run/secrets"), pass, [][pathKeySize]byte{name("token")}, true},
		{"/var/run/docker.sock", key("/var/run/docker."), pass, [][pathKeySize]byte{name("docker.sock")}, true},
		{"/home/*/.ssh/id_rsa", key("/home/"), passByName, [][pathKeySize]byte{name("id_rsa")}, false},
		{"/home/*/.ssh/*", key("/home/"), pass, nil, false},
		{"/home/*/app.sock", key("/home/"), passByName, [][pathKeySize]byte{name("app.sock")}, true},
		{"/x/application_default_credentials.json", key("/x/application_d"), pass, [][pathKeySize]byte{name("application_defa")}, false},
		{"/123456789012345", key("/123456789012345"), pass, [][pathKeySize]byte{name("123456789012345")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			f, err := newFilter(fileRule(t, tt.pattern))
			if err != nil {
				t.Fatal(err)
			}
			if want := map[pathKey]uint8{tt.prefix: tt.value}; !maps.Equal(f.prefixes, want) {
				t.Errorf("prefixes = %v, want %v", f.prefixes, want)
			}
			if !slices.Equal(f.names, tt.names) {
				t.Errorf("names = %q, want %q", f.names, tt.names)
			}
			if f.sockets != tt.sockets || !f.file || f.exec || f.connect {
				t.Errorf("filter = %+v", f)
			}
		})
	}
}

// The kernel uses the longest start that fits a path, so a start that asks for
// more must not hide a shorter one that lets everything through.
func TestFilterStartsThatOverlap(t *testing.T) {
	tests := []struct {
		name  string
		paths string
		want  map[pathKey]uint8
	}{
		{"the same start", `"/home/*/a", "/home/*", "/home/*/b"`, map[pathKey]uint8{key("/home/"): pass}},
		{"a longer one below it", `"/home/bob/*/a", "/home/*"`,
			map[pathKey]uint8{key("/home/"): pass, key("/home/bob/"): pass}},
		{"a shorter one that asks for more", `"/home/*/a", "/home/bob/*"`,
			map[pathKey]uint8{key("/home/"): passByName, key("/home/bob/"): pass}},
		{"beside each other", `"/home/*/a", "/data/*"`,
			map[pathKey]uint8{key("/home/"): passByName, key("/data/"): pass}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := newFilter(ruleSet(t, "  - {id: F, severity: LOW, title: f, event: file, match_paths: ["+tt.paths+"]}\n"))
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(f.prefixes, tt.want) {
				t.Errorf("got %v, want %v", f.prefixes, tt.want)
			}
		})
	}
}

func TestFilterRefusesPatternsThatPassEverything(t *testing.T) {
	for _, pattern := range []string{"/*", "/e*", "/etc*", "/*/x", "/"} {
		t.Run(pattern, func(t *testing.T) {
			set := fileRule(t, pattern)
			if _, err := newFilter(set); err == nil {
				t.Error("newFilter accepted it")
			}
			// Watching must refuse it before anything is attached.
			err := (&Options{Rules: set, Store: &memoryStore{}}).check()
			if err == nil || !strings.Contains(err.Error(), "rule F") {
				t.Errorf("check = %v", err)
			}
		})
	}
	// A loader that let a bare * through must not get it past the sensor.
	for _, pattern := range []string{"*", "etc/*", "/*/x", ""} {
		set := &rules.Set{Runtime: []rules.RuntimeRule{{ID: "F", Event: "file", MatchPaths: []string{pattern}}}}
		if _, err := newFilter(set); err == nil {
			t.Errorf("newFilter accepted %q", pattern)
		}
	}
}

func TestHooksFollowTheRules(t *testing.T) {
	exec := `  - {id: E, severity: LOW, title: e, match_binaries: [sh]}` + "\n"
	connect := `  - {id: C, severity: LOW, title: c, event: connect, match_ports: [1]}` + "\n"
	file := `  - {id: F, severity: LOW, title: f, event: file, match_paths: [/etc/shadow]}` + "\n"
	socket := `  - {id: S, severity: LOW, title: s, event: file, match_paths: [/run/docker.sock]}` + "\n"
	opens := []string{"sys_enter_openat", "sys_enter_openat2"}
	tests := []struct {
		name, rules, arch string
		want              []string
	}{
		{"programs only", exec, "amd64", []string{"sched_process_exec"}},
		{"connections only", connect, "arm64", []string{"sys_enter_connect"}},
		{"files", file, "arm64", opens},
		{"files where open still exists", file, "amd64", append(slices.Clone(opens), "sys_enter_open")},
		{"a socket file is opened by connecting", socket, "arm64", append([]string{"sys_enter_connect"}, opens...)},
		{"all", exec + connect + file, "arm64", append([]string{"sched_process_exec", "sys_enter_connect"}, opens...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := newFilter(ruleSet(t, tt.rules))
			if err != nil {
				t.Fatal(err)
			}
			if got := hookNames(f, tt.arch); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKillRulesAreNamed(t *testing.T) {
	set := ruleSet(t, `  - {id: E, severity: LOW, title: e, match_binaries: [sh]}`+"\n")
	for _, tt := range []struct {
		kill []string
		ok   bool
	}{{nil, true}, {[]string{"E"}, true}, {[]string{"E", "X"}, false}, {[]string{"*"}, false}, {[]string{""}, false}} {
		err := (&Options{Rules: set, Store: &memoryStore{}, KillRules: tt.kill}).check()
		if (err == nil) != tt.ok {
			t.Errorf("kill %q: %v", tt.kill, err)
		}
	}
}

func hookNames(f filter, arch string) []string {
	var out []string
	for _, h := range hooks(f, arch) {
		out = append(out, h.name)
	}
	return out
}
