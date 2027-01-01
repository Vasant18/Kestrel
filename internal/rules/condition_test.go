package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

var now = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

// posture parses one posture rule whose where is given as flow YAML.
func posture(where string) (*Set, error) {
	return Parse([]byte(fmt.Sprintf(`posture_rules:
  - {id: P, severity: HIGH, category: storage, title: t, resource: BUCKET, fix: f, where: [%s]}
`, where)))
}

func TestConditions(t *testing.T) {
	p := map[string]any{
		model.PropPublic: true, model.PropEncrypted: false, model.PropEngine: "postgres",
		model.PropMinTLS: 1.1, model.PropBackupDays: 7, model.PropSeverity: "HIGH",
		model.PropOpenPorts: []any{"tcp/443", "tcp/8000-9000"}, model.PropCreatedAt: "2026-06-01T00:00:00Z",
	}
	tests := []struct {
		where   string
		want    Truth
		missing string
	}{
		{`{property: public, is: true}`, Yes, ""},
		{`{property: public, not: true}`, No, ""},
		{`{property: encrypted, is: false}`, Yes, ""},
		{`{property: engine, in: [mysql, postgres]}`, Yes, ""},
		{`{property: engine, in: [mysql]}`, No, ""},
		{`{property: engine, matches: ["post*"]}`, Yes, ""},
		{`{property: engine, matches: ["my*", "?"]}`, No, ""},
		{`{property: open_ports, matches: ["tcp/4?3"]}`, Yes, ""},
		{`{property: open_ports, contains: tcp/443}`, Yes, ""},
		{`{property: open_ports, contains: tcp/44}`, No, ""},
		{`{property: open_ports, reaches: [22, 8080]}`, Yes, ""},
		{`{property: open_ports, reaches: [22]}`, No, ""},
		{`{property: min_tls, below: 1.2}`, Yes, ""},
		{`{property: backup_days, at_least: 7}`, Yes, ""},
		{`{property: backup_days, below: 7}`, No, ""},
		{`{property: created_at, older_than_days: 14}`, Yes, ""},
		{`{property: created_at, older_than_days: 15}`, No, ""},
		{`{property: severity, at_least: HIGH}`, Yes, ""},
		{`{property: severity, at_least: CRITICAL}`, No, ""},

		// What is absent is not judged, whichever way the question is put.
		{`{property: versioned, is: false}`, Unknown, "versioned"},
		{`{property: versioned, not: true}`, Unknown, "versioned"},
		{`{property: allowed_cidrs, contains: 0.0.0.0/0}`, Unknown, "allowed_cidrs"},
		{`{property: public, is: true}, {property: versioned, is: false}`, Unknown, "versioned"},
		{`{property: versioned, is: false}, {property: public, is: false}`, No, ""},
		{`{any: [{property: versioned, is: false}, {property: public, is: true}]}`, Yes, ""},
		{`{any: [{property: versioned, is: false}, {property: public, is: false}]}`, Unknown, "versioned"},
		{`{any: [{property: encrypted, is: true}, {property: public, is: false}]}`, No, ""},
	}
	for _, tt := range tests {
		s, err := posture(tt.where)
		if err != nil {
			t.Errorf("%s: %v", tt.where, err)
			continue
		}
		got, missing := All(s.Posture[0].Where, Properties(p), now)
		if got != tt.want || missing != tt.missing {
			t.Errorf("%s = %d, missing %q; want %d, %q", tt.where, got, missing, tt.want, tt.missing)
		}
	}
}

func TestASeverityNobodyRatedIsUnknown(t *testing.T) {
	c := []Condition{{Property: model.PropSeverity, AtLeast: "HIGH"}}
	if got, _ := All(c, Properties(map[string]any{model.PropSeverity: "UNKNOWN"}), now); got != Unknown {
		t.Errorf("an unrated severity answered %d", got)
	}
}

func TestConditionsAreRefused(t *testing.T) {
	for where, want := range map[string]string{
		`{property: nope, is: true}`:                                     "is not known",
		`{property: public}`:                                             "needs one comparison, and has 0",
		`{property: public, is: true, not: false}`:                       "needs one comparison, and has 2",
		`{property: public, is: "yes"}`:                                  "does not fit a bool",
		`{property: backup_days, is: seven}`:                             "does not fit a number",
		`{property: open_ports, is: tcp/22}`:                             "does not fit a list",
		`{property: engine, in: []}`:                                     "is empty",
		`{property: engine, in: [a, 3]}`:                                 "does not fit a string",
		`{property: engine, matches: []}`:                                "is empty",
		`{property: engine, reaches: [22]}`:                              "needs a list of ports",
		`{property: public, matches: ["*"]}`:                             "needs a string or a list",
		`{property: engine, contains: a}`:                                "needs a list",
		`{property: open_ports, reaches: [0]}`:                           "is not a port",
		`{property: engine, at_least: 3}`:                                "needs a number",
		`{property: severity, at_least: BAD}`:                            "needs a number",
		`{property: public, older_than_days: 3}`:                         "needs a time",
		`{property: public, known: true}`:                                "is reported as not judged",
		`{any: [{property: public, is: true}]}`:                          "two conditions or more",
		`{any: [{property: public, is: true}, {property: x, is: true}]}`: "is not known",
		`{property: public, any: [{property: public, is: true}, {property: public, is: true}]}`: "can hold nothing else",
		`{property: public, equals: true}`:                   "not found",
		`{property: public, is: true, protocol: tcp}`:        "goes with reaches",
		`{property: open_ports, reaches: [22], protocol: x}`: "tcp or udp",
	} {
		if _, err := posture(where); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", where, err, want)
		}
	}
}

func TestReaches(t *testing.T) {
	for _, tt := range []struct {
		open []string
		port int
		want bool
	}{
		{nil, 22, false},
		{[]string{"all"}, 22, true},
		{[]string{"tcp/20-25"}, 22, true},
		{[]string{"udp/22"}, 22, true},
		{[]string{"icmp/22"}, 22, false},
		{[]string{"tcp/23-25"}, 22, false},
		{[]string{"garbage"}, 22, true}, // an entry that can not be read is not proof that a port is closed
		{[]string{"tcp/a-b"}, 22, true},
	} {
		if got := Reaches(tt.open, []int{tt.port}); got != tt.want {
			t.Errorf("Reaches(%v, %d) = %v", tt.open, tt.port, got)
		}
	}
}

// SSH, RDP and the databases are reached over TCP, so an open UDP port is not them.
func TestReachesOverAProtocol(t *testing.T) {
	c := Condition{Property: model.PropOpenPorts, Reaches: []int{22}, Protocol: "tcp"}
	for entry, want := range map[string]Truth{
		"tcp/22": Yes, "TCP/20-25": Yes, "udp/22": No, "sctp/0-65535": No, "all": Yes, "garbage": Yes,
	} {
		get := func(string) any { return []string{entry} }
		if got, _ := All([]Condition{c}, get, time.Time{}); got != want {
			t.Errorf("%s: %v, want %v", entry, got, want)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, tt := range []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true}, {"a*c", "abbbc", true}, {"a*c", "abbb", false}, {"a?c", "abc", true}, {"a?c", "ac", false},
		{"s3:Get*", "s3:GetObject", true}, {"*a*b", "xaxbxb", true}, {"", "", true}, {"", "a", false},
		{"[a]", "a", false}, {strings.Repeat("*a", 30), strings.Repeat("a", 2000) + "b", false},
	} {
		if got := Glob(tt.pattern, tt.s); got != tt.want {
			t.Errorf("Glob(%q, %.10q) = %v", tt.pattern, tt.s, got)
		}
	}
}
