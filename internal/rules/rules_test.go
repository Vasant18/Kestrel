package rules

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func parse(t *testing.T, text string) *Set {
	t.Helper()
	s, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExtendsAndDisable(t *testing.T) {
	base, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	s := parse(t, "extends: builtin\ndisable: [TOXIC-003]\nruntime_rules:\n  - {id: MINE, severity: LOW, title: t, match_binaries: [nc]}\n")
	ids := map[string]bool{}
	for _, r := range s.All() {
		ids[r.ID] = true
	}
	if len(ids) != len(base.All()) || ids["TOXIC-003"] || !ids["MINE"] || !ids["TOXIC-001"] {
		t.Errorf("%d rules, TOXIC-003 %v, MINE %v", len(ids), ids["TOXIC-003"], ids["MINE"])
	}
	for text, want := range map[string]string{
		"extends: builtin\ndisable: [NOPE]\n": "no built-in rule",
		"extends: other\n":                    "can only be builtin",
		"disable: [TOXIC-001]\n":              "needs extends",
		"extends: builtin\nruntime_rules:\n  - {id: TOXIC-001, severity: LOW, title: t, match_binaries: [nc]}\n": "defined twice",
	} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want %q", text, err, want)
		}
	}
}

func TestPathRulesAreRefused(t *testing.T) {
	for steps, want := range map[string]string{
		`{node: [INTERNET]}`:                                                                                               "two steps or more",
		`{node: [INTERNET]}, {has: {edge: HAS_CVE}}`:                                                                       "never moves",
		`{node: [INTERNET], hops: 2}, {edge: [EXPOSES], node: [MACHINE]}`:                                                  "the start has no edge",
		`{has: {edge: HAS_CVE}}, {edge: [EXPOSES], node: [MACHINE]}`:                                                       "must stand alone",
		`{node: [INTERNET]}, {edge: [EXPOSES], node: [MACHINE], has: {edge: HAS_CVE}}`:                                     "must stand alone",
		`{node: [INTERNET]}, {edge: [EXPOSES]}`:                                                                            "node is missing",
		`{node: [INTERNET]}, {node: [MACHINE]}`:                                                                            "edge is missing",
		`{node: [INTERNET]}, {edge: [FLIES], node: [MACHINE]}`:                                                             "edge type",
		`{node: [INTERNET]}, {edge: [EXPOSES], node: [MOON]}`:                                                              "node type",
		`{node: [INTERNET]}, {edge: [EXPOSES], node: [MACHINE], hops: 9}`:                                                  "hops must be",
		`{node: [INTERNET], subject: true}, {edge: [EXPOSES], node: [MACHINE], subject: true}`:                             "only one step",
		`{node: [IDENTITY]}, {edge: [CAN_ASSUME], node: [IDENTITY], hops: 7}, {edge: [CAN_READ], node: [BUCKET], hops: 6}`: "the limit is 12",
	} {
		_, err := Parse([]byte("path_rules:\n  - {id: P, severity: HIGH, title: t, path: [" + steps + "]}\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", steps, err, want)
		}
	}
}

func TestRuntimeEvents(t *testing.T) {
	s := parse(t, `runtime_rules:
  - {id: SHELL, severity: HIGH, title: t, match_binaries: [sh, bash]}
  - {id: META, severity: HIGH, title: t, event: connect, match_addresses: [169.254.169.254/32, "fd00:ec2::254/128"]}
  - {id: MINER, severity: HIGH, title: t, event: connect, match_ports: [3333], not_binaries: [prometheus]}
  - {id: SHADOW, severity: HIGH, title: t, event: file, match_paths: [/etc/shadow, /root/.ssh/*]}
`)
	for _, tt := range []struct {
		event model.RuntimeEvent
		want  string
	}{
		{model.RuntimeEvent{Filename: "/bin/sh"}, "SHELL"}, // no kind is a program start
		{model.RuntimeEvent{Kind: "exec", Filename: "/bin/shell"}, ""},
		{model.RuntimeEvent{Kind: "connect", Comm: "sh", Address: "10.0.0.1", Port: 80}, ""},
		{model.RuntimeEvent{Kind: "connect", Address: "169.254.169.254", Port: 80}, "META"},
		{model.RuntimeEvent{Kind: "connect", Address: "::ffff:169.254.169.254", Port: 80}, "META"},
		{model.RuntimeEvent{Kind: "connect", Address: "fd00:ec2::254", Port: 80}, "META"},
		{model.RuntimeEvent{Kind: "connect", Address: "junk", Port: 80}, ""},
		{model.RuntimeEvent{Kind: "connect", Address: "1.2.3.4", Port: 3333}, "MINER"},
		{model.RuntimeEvent{Kind: "connect", Comm: "prometheus", Address: "1.2.3.4", Port: 3333}, ""},
		{model.RuntimeEvent{Kind: "file", Filename: "/etc/shadow"}, "SHADOW"},
		{model.RuntimeEvent{Kind: "file", Filename: "/tmp/../etc/shadow"}, "SHADOW"},
		{model.RuntimeEvent{Kind: "file", Filename: "../etc/shadow"}, "SHADOW"},
		{model.RuntimeEvent{Kind: "file", Filename: "/etc/shadow.bak"}, ""},
		{model.RuntimeEvent{Kind: "file", Filename: "/root/.ssh/id_ed25519"}, "SHADOW"},
		{model.RuntimeEvent{Kind: "file", Filename: "id_ed25519"}, ""},
	} {
		var ids []string
		for _, r := range s.Match(tt.event) {
			ids = append(ids, r.ID)
		}
		if got := strings.Join(ids, ","); got != tt.want {
			t.Errorf("%+v matched %q, want %q", tt.event, got, tt.want)
		}
	}
}

func TestRuntimeRulesAreRefused(t *testing.T) {
	for rule, want := range map[string]string{
		`event: exec`: "match_binaries is empty",
		`event: exec, match_binaries: [sh], match_ports: [1]`: "for other events",
		`event: file, match_binaries: [sh]`:                   "needs match_paths",
		`event: file, match_paths: [etc/shadow]`:              "absolute path",
		`event: file, match_paths: ["/etc/a*b/x"]`:            "absolute path",
		`event: file, match_paths: ["/etc/../x"]`:             "absolute path",
		`event: connect`:                              "needs match_ports",
		`event: connect, match_ports: [70000]`:        "is not a port",
		`event: connect, match_addresses: [10.0.0.1]`: "is not a range",
		`event: write, match_binaries: [sh]`:          "is not exec, connect or file",
		`match_binaries: [/bin/sh]`:                   "is not a program name",
	} {
		_, err := Parse([]byte("runtime_rules:\n  - {id: R, severity: HIGH, title: t, " + rule + "}\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", rule, err, want)
		}
	}
}

func TestPathPatterns(t *testing.T) {
	for _, tt := range []struct {
		pattern, file string
		want          bool
	}{
		{"/home/*/.ssh/id_rsa", "/home/bob/.ssh/id_rsa", true},
		{"/home/*/.ssh/id_rsa", "/home/bob/../eve/.ssh/id_rsa", true},
		{"/home/*/.ssh/id_rsa", "id_rsa", true},
		{"/home/*/.ssh/id_rsa", "/home/a/b/.ssh/id_rsa", false},
		{"/home/*/.ssh/id_rsa", "/home/.ssh/id_rsa", false},
		{"/home/*/.ssh/id_rsa", "/home/bob/.ssh/id_rsa.pub", false},
		{"/home/*/.ssh/id_rsa", "/home/bob", false},
		{"/home/*/.ssh/id_rsa", "/srv/bob/.ssh/id_rsa", false},
		{"/home/*/.ssh/*", "/home/bob/.ssh/any/key", true},
		{"/home/*/.ssh/*", "/home/bob/.sshx/key", false},
		{"/home/*/.ssh/*", "key", false},
		{"/a/*/b/*/c", "/a/1/b/2/c", true},
		{"/a/*/b/*/c", "/a/1/b/2/3/c", false},
	} {
		if got := matchPath(tt.pattern, tt.file); got != tt.want {
			t.Errorf("%s and %s: %v", tt.pattern, tt.file, got)
		}
	}
}

func TestActivityRules(t *testing.T) {
	s := parse(t, `activity_rules:
  - {id: A, severity: HIGH, title: t, provider: aws, actions: ["signin:ConsoleLogin", "iam:Create*"], where: [{field: mfa, is: false}, {field: actor, not: ci}]}
  - {id: B, severity: HIGH, title: t, provider: aws, actions: ["*"], where: [{field: user_agent, matches: ["*kali*"]}]}
`)
	yes, no := true, false
	event := func(change func(*model.ActivityEvent)) *model.ActivityEvent {
		e := &model.ActivityEvent{Provider: "aws", Action: "iam:CreateUser", Actor: "ana", MFA: &no}
		change(e)
		return e
	}
	for name, tt := range map[string]struct {
		rule int
		e    *model.ActivityEvent
		want bool
	}{
		"match":          {0, event(func(e *model.ActivityEvent) {}), true},
		"other provider": {0, event(func(e *model.ActivityEvent) { e.Provider = "gcp" }), false},
		"other action":   {0, event(func(e *model.ActivityEvent) { e.Action = "iam:GetUser" }), false},
		"with mfa":       {0, event(func(e *model.ActivityEvent) { e.MFA = &yes }), false},
		"mfa not said":   {0, event(func(e *model.ActivityEvent) { e.MFA = nil }), false},
		"excluded actor": {0, event(func(e *model.ActivityEvent) { e.Actor = "ci" }), false},
		"actor not said": {0, event(func(e *model.ActivityEvent) { e.Actor = "" }), false},
		"agent matches":  {1, event(func(e *model.ActivityEvent) { e.UserAgent = "aws-cli kali" }), true},
		"agent not said": {1, event(func(e *model.ActivityEvent) {}), false},
	} {
		if got := s.Activity[tt.rule].Matches(tt.e); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for rule, want := range map[string]string{
		`actions: ["*"]`:                          "provider is missing",
		`provider: aws`:                           "actions is empty",
		`provider: mars, actions: ["*"]`:          "is not known",
		`provider: aws, actions: ["*"], count: 3`: "go together",
		`provider: aws, actions: ["*"], where: [{field: password, is: x}]`:     "is not known",
		`provider: aws, actions: ["*"], where: [{field: mfa, is: "false"}]`:    "another kind",
		`provider: aws, actions: ["*"], where: [{field: actor}]`:               "needs one comparison",
		`provider: aws, actions: ["*"], where: [{field: mfa, matches: ["x"]}]`: "a text field",
	} {
		_, err := Parse([]byte("activity_rules:\n  - {id: R, severity: HIGH, title: t, " + rule + "}\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", rule, err, want)
		}
	}
}

func TestExceptions(t *testing.T) {
	s := parse(t, `extends: builtin
exceptions:
  - {rule: TOXIC-001, resource: "container:*", reason: lab, until: 2026-06-15}
`)
	e := s.Exceptions[0]
	if e.Expired(now) || !e.Expired(now.AddDate(0, 0, 1)) {
		t.Error("an exception holds through its last day and no longer")
	}
	if !e.Covers("TOXIC-001", "container:docker:x") || e.Covers("TOXIC-002", "container:docker:x") || e.Covers("TOXIC-001", "machine:x") {
		t.Error("an exception covers one rule and the resources its pattern matches")
	}
	for ex, want := range map[string]string{
		`{rule: NOPE, resource: a, reason: b}`:                          "no such rule",
		`{rule: TOXIC-001, resource: a}`:                                "a reason",
		`{rule: TOXIC-001, reason: b}`:                                  "a resource",
		`{rule: TOXIC-001, resource: a, reason: b, until: next summer}`: "is not a date",
	} {
		_, err := Parse([]byte("extends: builtin\nexceptions: [" + ex + "]\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", ex, err, want)
		}
	}
}

func TestEveryBuiltinPropertyIsRegistered(t *testing.T) {
	s, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Posture {
		for _, p := range PropertiesOf(slices.Concat(r.Applies, r.Where)) {
			if _, ok := model.PropertyKind(p); !ok {
				t.Errorf("rule %s asks about %s", r.ID, p)
			}
		}
	}
}

// A finding without a way out is only a complaint.
func TestBuiltinRulesSayHowToFix(t *testing.T) {
	set, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.All() {
		// Rules on events say what happened, not what is set wrong.
		if r.Fix == "" && (r.Kind == KindStatic || r.Kind == KindPosture || r.Kind == KindPath) {
			t.Errorf("%s has no fix", r.ID)
		}
	}
}

func TestHalfARuleIsRefused(t *testing.T) {
	const (
		rule = "id: P, severity: HIGH, title: t, "
		good = "resource: MACHINE, category: compute, fix: f, where: [{property: public, is: true}]"
		bad  = "[{property: nope, is: true}]"
	)
	path := func(steps string) string { return "path_rules: [{" + rule + "path: [" + steps + "]}]" }
	posture := func(old, new string) string {
		return "posture_rules: [{" + rule + strings.Replace(good, old, new, 1) + "}]"
	}
	for in, want := range map[string]string{
		posture("MACHINE", "MOON"):                                                                                 "not a node type",
		posture("[{property: public, is: true}]", "[]"):                                                            "where is empty",
		posture("category: compute, ", ""):                                                                         "category is missing",
		posture("fix: f, ", ""):                                                                                    "fix is missing",
		posture("fix: f, ", "fix: f, applies: "+bad+", "):                                                          "applies",
		posture("fix: f, ", "fix: f, controls: {\"A B\": [x]}, "):                                                  "controls",
		posture("fix: f, ", "fix: f, controls: {soc2: []}, "):                                                      "controls",
		path("{node: [INTERNET]}, {edge: [EXPOSES], node: [MACHINE]}, {has: {edge: X}}"):                           "edge type",
		path("{node: [INTERNET]}, {edge: [EXPOSES], node: [MACHINE]}, {has: {edge: HAS_CVE, where: " + bad + "}}"): "is not known",
		path("{node: [INTERNET]}, {edge: [EXPOSES], node: [MACHINE], where: " + bad + "}"):                         "is not known",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", in, err, want)
		}
	}
	// A file that can not be read is not a file without rules of its own.
	for _, file := range []string{filepath.Join(t.TempDir(), "none.yaml"), t.TempDir()} {
		if set, err := Load(file); err == nil || set != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}
