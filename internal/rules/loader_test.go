package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestDefaultRulesLoad(t *testing.T) {
	s, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	// Provider files add their own; these have to stay, and in this order.
	var ids []string
	for _, r := range s.Static {
		ids = append(ids, r.ID)
	}
	for _, r := range s.Runtime {
		ids = append(ids, r.ID)
	}
	ids = slices.DeleteFunc(ids, func(id string) bool {
		return !strings.HasPrefix(id, "TOXIC-") && !strings.HasPrefix(id, "RT-00")
	})
	want := []string{"TOXIC-001", "TOXIC-002", "TOXIC-003", "TOXIC-004", "RT-001", "RT-002", "RT-003"}
	if len(ids) < len(want) || !slices.Equal(ids[:len(want)], want) {
		t.Errorf("rule ids = %v, want %v first", ids, want)
	}
}

func TestMistakesFailToLoad(t *testing.T) {
	static := func(body string) string {
		return "static_rules:\n  - id: A\n    severity: HIGH\n    title: t\n    conditions:\n" + body
	}
	tests := []struct{ name, in, want string }{
		{"empty file", "", "no rules"},
		{"empty lists", "static_rules: []\n", "no rules"},
		{"unknown top field", "statc_rules: []\n", "not found"},
		{"unknown condition", static("      is_rot: true\n"), "not found"},
		{"false condition", static("      is_root: false\n"), "only be true"},
		{"no condition", static("      {}\n"), "no conditions"},
		{"bad cve severity", static("      min_cve_severity: SEVERE\n"), "not a severity"},
		{"bad severity", "static_rules:\n  - id: A\n    severity: high\n    title: t\n    conditions: {is_root: true}\n", "severity"},
		{"no title", "static_rules:\n  - id: A\n    severity: HIGH\n    conditions: {is_root: true}\n", "title"},
		{"bad id", "static_rules:\n  - id: \"a b\"\n    severity: HIGH\n    title: t\n    conditions: {is_root: true}\n", "rule id"},
		{"duplicate id", static("      is_root: true\n") + "runtime_rules:\n  - {id: A, severity: HIGH, title: t, match_binaries: [sh]}\n", "twice"},
		{"no binaries", "runtime_rules:\n  - {id: A, severity: HIGH, title: t}\n", "empty"},
		{"path as binary", "runtime_rules:\n  - {id: A, severity: HIGH, title: t, match_binaries: [/bin/sh]}\n", "program name"},
		{"second document", "runtime_rules:\n  - {id: A, severity: HIGH, title: t, match_binaries: [sh]}\n---\nstatic_rules: []\n", "one YAML document"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestLoadRefusesLargeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.yaml")
	if err := os.WriteFile(p, make([]byte, maxFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("Load error = %v", err)
	}
}

func TestMatch(t *testing.T) {
	s, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		filename, comm string
		want           []string
	}{
		{"/bin/sh", "sh", []string{"RT-001"}},
		{"/bin/busybox", "busybox", []string{"RT-001"}},
		{"/usr/bin/curl", "curl", []string{"RT-002"}},
		{"/usr/local/bin/pip", "python3", []string{"RT-003"}},
		{"/proc/self/fd/3", "bash", []string{"RT-001"}},
		{"/usr/bin/shred", "shred", nil},
		{"", "", nil},
	}
	for _, tt := range tests {
		var got []string
		for _, r := range s.Match(model.RuntimeEvent{Filename: tt.filename, Comm: tt.comm}) {
			got = append(got, r.ID)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.filename, tt.comm, got, tt.want)
		}
	}
}
