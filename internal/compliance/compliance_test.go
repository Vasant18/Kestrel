package compliance

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Sizes of the lists, so that a control cannot go missing unnoticed.
var sizes = map[string]struct {
	controls int
	partial  bool
}{
	"cis-aws-5.0.0":         {63, false},
	"cis-azure-3.0.0":       {159, true},
	"cis-gcp-4.0.0":         {84, false},
	"cis-kubernetes-1.12.0": {131, false},
	"iso-27001-2022":        {93, false},
	"nist-csf-2.0":          {106, false},
	"pci-dss-4.0":           {81, true},
	"soc2":                  {61, false},
}

func TestCatalogues(t *testing.T) {
	all := Frameworks()
	if len(all) != len(sizes) {
		t.Fatalf("frameworks = %v", all)
	}
	for _, f := range all {
		want, ok := sizes[f.ID]
		if !ok || f.Name == "" {
			t.Errorf("unexpected framework %+v", f)
			continue
		}
		r, err := Judge(f.ID, &rules.Set{}, nil, time.Time{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if r.Total != want.controls || r.ListPartial != want.partial {
			t.Errorf("%s: %d controls, partial list %v; want %+v", f.ID, r.Total, r.ListPartial, want)
		}
		if r.Covered != 0 || r.Counts[StatusNotCovered] != r.Total {
			t.Errorf("%s: with no rules, covered %d, counts %v", f.ID, r.Covered, r.Counts)
		}
	}
}

func TestBadCataloguesAreRefused(t *testing.T) {
	const head = "name: x\ntitle: X\nlisted: complete\n"
	for name, doc := range map[string]string{
		"unknown field": head + "controls: [{id: '1', text: t, extra: 1}]",
		"twice":         head + "controls: [{id: '1', text: t}, {id: '1', text: u}]",
		"no text":       head + "controls: [{id: '1', text: ' '}]",
		"no id":         head + "controls: [{text: t}]",
		"no controls":   head,
		"listed":        "name: x\ntitle: X\nlisted: mostly\ncontrols: [{id: '1', text: t}]",
		"two documents": head + "controls: [{id: '1', text: t}]\n---\nname: y",
	} {
		if _, err := parseCatalogue([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every control that a built-in rule names must exist in its catalogue.
func TestBuiltinRulesNameKnownControls(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	all, err := catalogues()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]map[string]bool{}
	for _, c := range all {
		known[c.Name] = map[string]bool{}
		for _, e := range c.Controls {
			known[c.Name][e.ID] = true
		}
	}
	for _, r := range set.All() {
		for framework, ids := range r.Controls {
			if known[framework] == nil {
				t.Errorf("%s: there is no framework %q", r.ID, framework)
				continue
			}
			for _, id := range ids {
				if !known[framework][id] {
					t.Errorf("%s: %s has no control %q", r.ID, framework, id)
				}
			}
		}
	}
}

// posture makes a rule that names controls of the AWS benchmark.
func posture(id string, controls ...string) rules.PostureRule {
	return rules.PostureRule{ID: id, Severity: "HIGH", Controls: rules.Controls{"cis-aws-5.0.0": controls}}
}

func control(t *testing.T, r *Report, id string) Control {
	t.Helper()
	i := slices.IndexFunc(r.Controls, func(c Control) bool { return c.ID == id })
	if i < 0 {
		t.Fatalf("no control %s", id)
	}
	return r.Controls[i]
}

func TestStatus(t *testing.T) {
	check := func(id string, passed, failed, unknown, accepted int) model.Check {
		return model.Check{RuleID: id, Passed: passed, Failed: failed, Unknown: unknown, Accepted: accepted}
	}
	tests := []struct {
		name    string
		checks  []model.Check
		status  Status
		partial bool
		label   string
	}{
		{"both pass", []model.Check{check("A", 2, 0, 0, 0), check("B", 1, 0, 0, 0)}, StatusPass, false, "pass"},
		{"one fails", []model.Check{check("A", 2, 1, 0, 0), check("B", 1, 0, 0, 0)}, StatusFail, false, "fail"},
		{"fail before unknown", []model.Check{check("A", 0, 1, 0, 0), check("B", 0, 0, 1, 0)}, StatusFail, false, "fail"},
		{"unknown", []model.Check{check("A", 5, 0, 1, 0), check("B", 1, 0, 0, 0)}, StatusUnknown, false, "unknown"},
		{"a rule was not evaluated", []model.Check{check("A", 2, 0, 0, 0)}, StatusUnknown, false, "unknown"},
		{"nothing was evaluated", nil, StatusUnknown, false, "unknown"},
		{"nothing to judge", []model.Check{check("A", 0, 0, 0, 0), check("B", 0, 0, 0, 0)}, StatusNoResources, false, "no resources"},
		{"one rule had nothing", []model.Check{check("A", 2, 0, 0, 0), check("B", 0, 0, 0, 0)}, StatusPass, true, "pass (partly checked)"},
		{"accepted", []model.Check{check("A", 0, 0, 0, 1), check("B", 1, 0, 0, 0)}, StatusPass, false, "pass"},
		{"checks of one rule add up", []model.Check{check("A", 1, 0, 0, 0), check("A", 0, 1, 0, 0), check("B", 1, 0, 0, 0)}, StatusFail, false, "fail"},
	}
	set := &rules.Set{Posture: []rules.PostureRule{posture("A", "1.4"), posture("B", "1.4")}}
	for _, tt := range tests {
		r, err := Judge("cis-aws-5.0.0", set, tt.checks, time.Now(), true)
		if err != nil {
			t.Fatal(err)
		}
		c := control(t, r, "1.4")
		if c.Status != tt.status || c.Partial != tt.partial || c.label() != tt.label {
			t.Errorf("%s: %s partial=%v %q", tt.name, c.Status, c.Partial, c.label())
		}
		if r.Covered != 1 || r.Counts[tt.status] != 1 || r.Counts[StatusNotCovered] != r.Total-1 {
			t.Errorf("%s: covered %d, counts %v", tt.name, r.Covered, r.Counts)
		}
	}
}

func TestPartlyCheckedControlsAndRuleKinds(t *testing.T) {
	c := rules.Controls{"cis-aws-5.0.0": {"1.6"}, "soc2": {"CC6.1"}}
	set := &rules.Set{
		Posture:  []rules.PostureRule{{ID: "P", Controls: c}},
		Static:   []rules.StaticRule{{ID: "S", Controls: rules.Controls{"cis-aws-5.0.0": {"1.7"}}}},
		Paths:    []rules.PathRule{{ID: "T", Controls: rules.Controls{"cis-aws-5.0.0": {"1.8"}}}},
		Activity: []rules.ActivityRule{{ID: "E", Controls: rules.Controls{"cis-aws-5.0.0": {"4.3"}}}},
	}
	checks := []model.Check{{RuleID: "P", Passed: 1}, {RuleID: "S", Passed: 1}, {RuleID: "T", Passed: 1}}
	r, err := Judge("cis-aws-5.0.0", set, checks, time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	// 1.6 asks for more than a setting shows, so its pass is partly checked.
	if got := control(t, r, "1.6").label(); got != "pass (partly checked)" {
		t.Errorf("1.6: %s", got)
	}
	if control(t, r, "1.7").Status != StatusPass || control(t, r, "1.8").Status != StatusPass {
		t.Error("static or path rules cover nothing")
	}
	// A rule on events says nothing about how things are.
	if got := control(t, r, "4.3"); got.Status != StatusNotCovered {
		t.Errorf("4.3: %+v", got)
	}
	soc, err := Judge("soc2", set, checks, time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	if got := control(t, soc, "CC6.1").label(); got != "pass (partly checked)" {
		t.Errorf("CC6.1: %s", got)
	}
}

func TestOutput(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	set.Posture = append(set.Posture, posture("A", "1.4"), posture("B", "1.3"))
	checks := []model.Check{{RuleID: "A", Failed: 2, Accepted: 1}, {RuleID: "B", Passed: 1}}
	for _, f := range Frameworks() {
		for _, complete := range []bool{true, false} {
			r, err := Judge(f.ID, set, checks, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), complete)
			if err != nil {
				t.Fatal(err)
			}
			sum := 0
			for _, n := range r.Counts {
				sum += n
			}
			if sum != r.Total || len(r.Controls) != r.Total || r.Covered != r.Total-r.Counts[StatusNotCovered] {
				t.Errorf("%s: totals do not add up: %d %d %d %v", f.ID, sum, r.Total, r.Covered, r.Counts)
			}
			var text, js, table bytes.Buffer
			if err := r.WriteText(&text); err != nil {
				t.Fatal(err)
			}
			if err := r.WriteJSON(&js); err != nil {
				t.Fatal(err)
			}
			if err := r.WriteCSV(&table); err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(text.String(), "\n")
			if !strings.Contains(first, "Kestrel covers ") || strings.Contains(first, "not the whole") != r.ListPartial {
				t.Errorf("%s: first line %q", f.ID, first)
			}
			if strings.Contains(text.String(), "INCOMPLETE") == complete {
				t.Errorf("%s: complete=%v:\n%s", f.ID, complete, first)
			}
			for _, out := range []string{text.String(), js.String(), table.String()} {
				low := strings.ToLower(out)
				for _, word := range []string{"compliant", "certified"} {
					if strings.Contains(low, word) {
						t.Errorf("%s: the report says %q", f.ID, word)
					}
				}
			}
			var back Report
			if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Total != r.Total || back.Complete != complete {
				t.Errorf("%s: JSON: %v %+v", f.ID, err, back.Framework)
			}
			rows, err := csv.NewReader(&table).ReadAll()
			if err != nil || len(rows) != r.Total+1 {
				t.Errorf("%s: %d rows, %v", f.ID, len(rows), err)
			}
		}
	}

	r, err := Judge("cis-aws-5.0.0", set, checks, time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	if err := r.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 failed, 1 accepted by exception; rules ", "Root user has no access key"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, text.String())
		}
	}
}

func TestCellsAreNotFormulas(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "+a": "'+a", "-a": "'-a", "@a": "'@a", "\ta": "'\ta", "\ra": "'\ra", "a=": "a=", "": ""} {
		if got := cell(in); got != want {
			t.Errorf("cell(%q) = %q", in, got)
		}
	}
}

func TestUnknownFramework(t *testing.T) {
	_, err := Judge("cis-aws\x1b[2J", &rules.Set{}, nil, time.Time{}, true)
	if err == nil || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "soc2") {
		t.Errorf("err = %v", err)
	}
	if _, err := Judge("soc2", nil, nil, time.Time{}, true); err == nil {
		t.Error("no rules accepted")
	}
}

// Where Kestrel's rules look at only part of what a control asks, its pass must
// not read as a full one.
func TestControlsJudgedInPartDoNotPassInFull(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var checks []model.Check
	for _, r := range set.All() {
		checks = append(checks, model.Check{RuleID: r.ID, Passed: 1})
	}
	r, err := Judge("cis-aws-5.0.0", set, checks, time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	for id, why := range map[string]string{
		"1.3":  "only active keys are counted",
		"1.15": "a policy that allows everything under a condition is not counted",
		"3.2":  "one trail of all regions with validation is enough",
		"3.3":  "that something records, not what it records",
		"3.5":  "one trail of all regions with a key is enough",
		"5.2":  "ports 22 and 3389 only",
		"5.3":  "ports 22 and 3389 only",
		"5.4":  "ports 22 and 3389 only",
	} {
		if c := control(t, r, id); c.label() != "pass (partly checked)" {
			t.Errorf("%s (%s): %s", id, why, c.label())
		}
	}
	// A whole check stays a full pass.
	for _, id := range []string{"1.4", "1.7", "2.1.4", "2.2.1", "3.7", "5.7"} {
		if c := control(t, r, id); c.label() != "pass" {
			t.Errorf("%s: %s", id, c.label())
		}
	}
}

// The benchmark asks for the setting, and so does the rule that reads it: an
// instance fails it although nothing reaches its address. The text must not say
// more than that.
func TestPublicAccessOfRDSIsAboutTheSetting(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	checks := []model.Check{{RuleID: "AWS-RDS-001", Passed: 1}, {RuleID: "AWS-RDS-002", Failed: 1}}
	r, err := Judge("cis-aws-5.0.0", set, checks, time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if c := control(t, r, "2.2.3"); c.Status != StatusFail || !strings.Contains(c.Title, "public access") || strings.Contains(c.Title, "reach") {
		t.Errorf("2.2.3: %s %q", c.Status, c.Title)
	}
}
