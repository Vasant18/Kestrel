package collector_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/collector"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type props = map[string]any

func codeRules(t *testing.T) []rules.PostureRule {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var out []rules.PostureRule
	for _, r := range set.Posture {
		if strings.HasPrefix(r.ID, "CODE-") || strings.HasPrefix(r.ID, "IMG-") || strings.HasPrefix(r.ID, "HOST-") {
			out = append(out, r)
		}
	}
	return out
}

// Each rule is judged once on what fails it, once on what passes it and once on
// a resource that does not say.
func TestCodeImageAndHostRules(t *testing.T) {
	image := func(more props) props {
		p := props{model.PropCVEScan: model.CVEScanOK}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	issue := func(category, severity string) props {
		return props{model.PropCategory: category, model.PropSeverity: severity}
	}
	tests := map[string]struct{ fails, passes, unknown props }{
		"CODE-001": {issue("infrastructure", "CRITICAL"), issue("infrastructure", "MEDIUM"), props{model.PropSeverity: "HIGH"}},
		"CODE-002": {issue("infrastructure", "MEDIUM"), issue("kubernetes", "MEDIUM"), props{model.PropCategory: "infrastructure"}},
		"CODE-003": {issue("kubernetes", "HIGH"), issue("dockerfile", "HIGH"), props{model.PropCategory: "kubernetes"}},
		"CODE-004": {issue("kubernetes", "MEDIUM"), issue("kubernetes", "LOW"), props{model.PropSeverity: "MEDIUM"}},
		"CODE-005": {issue("dockerfile", "HIGH"), issue("dockerfile", "LOW"), props{model.PropCategory: "dockerfile"}},
		"CODE-006": {issue("dockerfile", "MEDIUM"), issue("infrastructure", "MEDIUM"), props{model.PropSeverity: "MEDIUM"}},
		"CODE-007": {issue("dockerfile", "UNKNOWN"), issue("dockerfile", "HIGH"), props{}},
		"CODE-008": {props{model.PropProvider: "code"}, props{model.PropProvider: "image"}, props{}},
		"CODE-009": {props{model.PropCriticalCVEs: 1}, props{model.PropCriticalCVEs: 0}, props{}},
		"CODE-010": {props{model.PropHighCVEs: 3}, props{model.PropHighCVEs: 0}, props{}},
		"CODE-011": {props{model.PropSuppressedChecks: true}, props{model.PropSuppressedChecks: false}, props{}},
		"CODE-012": {props{model.PropUnpinnedModules: true}, props{model.PropUnpinnedModules: false}, props{}},
		"IMG-001":  {image(props{model.PropIsRoot: true}), image(props{model.PropIsRoot: false}), image(nil)},
		"IMG-002":  {props{model.PropProvider: "image"}, props{model.PropProvider: "docker"}, props{}},
		"IMG-003":  {image(props{model.PropEndOfLife: true}), image(props{model.PropEndOfLife: false}), image(nil)},
		"HOST-001": {props{model.PropSSHRootLogin: true}, props{model.PropSSHRootLogin: false}, props{}},
		"HOST-002": {props{model.PropSSHPasswordAuth: true}, props{model.PropSSHPasswordAuth: false}, props{}},
		"HOST-003": {props{model.PropShadowOpen: true}, props{model.PropShadowOpen: false}, props{}},
		"HOST-004": {props{model.PropSudoersOpen: true}, props{model.PropSudoersOpen: false}, props{}},
		"HOST-005": {props{model.PropAutoUpdate: false}, props{model.PropAutoUpdate: true}, props{}},
		"HOST-006": {props{model.PropHostFirewall: false}, props{model.PropHostFirewall: true}, props{}},
		"HOST-007": {props{model.PropEndOfLife: true}, props{model.PropEndOfLife: false}, props{}},
	}
	all := codeRules(t)
	if len(all) != len(tests) {
		t.Errorf("%d rules, %d cases", len(all), len(tests))
	}
	for _, r := range all {
		tt, ok := tests[r.ID]
		if !ok {
			t.Errorf("%s has no case", r.ID)
			continue
		}
		for want, p := range map[graph.Verdict]props{graph.Fails: tt.fails, graph.Passes: tt.passes, graph.NotJudged: tt.unknown} {
			if got, _ := graph.JudgePosture(&r, model.Node{Type: r.Resource, Properties: p}, time.Now()); got != want {
				t.Errorf("%s on %v = %v, want %v", r.ID, p, got, want)
			}
		}
		// A scan that left vulnerabilities out on purpose read no image.
		if strings.HasPrefix(r.ID, "IMG-") && r.Resource == model.NodeImage {
			for _, status := range []string{model.CVEScanSkipped, model.CVEScanUnavailable} {
				if got, _ := graph.JudgePosture(&r, model.Node{Properties: props{model.PropCVEScan: status}}, time.Now()); got != graph.DoesNotApply {
					t.Errorf("%s with cve_scan %s = %v", r.ID, status, got)
				}
			}
		}
	}
}

func judge(t *testing.T, scans ...model.Scan) (*graph.Graph, *graph.Evaluation) {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return graph.Judge(scans, set, time.Now())
}

func hostRules(e *graph.Evaluation) (found, warned []string) {
	for _, f := range e.Findings {
		if strings.HasPrefix(f.RuleID, "HOST-") {
			found = append(found, f.RuleID)
		}
	}
	for _, w := range e.Warnings {
		if strings.Contains(w, "HOST-") {
			warned = append(warned, w)
		}
	}
	slices.Sort(found)
	return found, warned
}

// A Docker scan reads no files of its machine, so the rules for hosts have
// nothing to say about it, and nothing to complain about.
func TestHostRulesOnlyForHostsThatWereRead(t *testing.T) {
	machine := model.ResourceID(model.NodeMachine, model.SourceHost, "abc")
	docker := model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: "abc"}, TakenAt: time.Now(), Complete: true,
		Nodes: []model.Node{{ID: machine, Type: model.NodeMachine, Label: "web-1", Properties: props{model.PropProvider: "docker", model.PropRunning: true}}}}
	_, e := judge(t, docker)
	if found, warned := hostRules(e); len(found)+len(warned) != 0 {
		t.Errorf("docker alone: %v %v", found, warned)
	}

	host := model.Scan{Source: model.Source{Kind: model.SourceHost, ID: "abc"}, TakenAt: time.Now(), Complete: true,
		Nodes: []model.Node{{ID: machine, Type: model.NodeMachine, Label: "web-1", Properties: props{
			model.PropProvider: "host", model.PropSSHPasswordAuth: true, model.PropSSHRootLogin: false,
		}}}}
	_, e = judge(t, docker, host)
	if found, warned := hostRules(e); !slices.Equal(found, []string{"HOST-002"}) || len(warned) != 5 {
		t.Errorf("with the host scan: %v %q", found, warned)
	}
}

// What the collectors make is judged and linked as the rules expect.
func TestCodeAndImageTogether(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	trivy := filepath.Join(t.TempDir(), "trivy")
	code, err := filepath.Abs("testdata/trivy_code.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := filepath.Abs("testdata/trivy_image_config.json")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$1\" in fs) cat '" + code + "';; *) cat '" + config + "';; esac\n"
	if err := os.WriteFile(trivy, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[remote \"origin\"]\nurl = git@github.com:Acme/App.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repository, err := collector.NewCode(dir, collector.TrivyOptions{Path: trivy})
	if err != nil {
		t.Fatal(err)
	}
	image, err := collector.NewImage("app:dev", collector.TrivyOptions{Path: trivy})
	if err != nil {
		t.Fatal(err)
	}
	var scans []model.Scan
	for _, c := range []model.Collector{repository, image} {
		s, err := c.Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		scans = append(scans, *s)
	}
	g, e := judge(t, scans...)

	built := false
	for _, edge := range g.Edges() {
		built = built || edge.Type == model.EdgeBuiltFrom && edge.To == model.RepositoryNodeID("github.com/acme/app")
	}
	if !built {
		t.Error("the image is not linked to its repository")
	}
	var found []string
	for _, f := range e.Findings {
		if !slices.Contains(found, f.RuleID) {
			found = append(found, f.RuleID)
		}
	}
	slices.Sort(found)
	want := []string{"CODE-001", "CODE-003", "CODE-004", "CODE-005", "CODE-007", "CODE-008", "CODE-009", "CODE-010", "IMG-002", "IMG-003"}
	if !slices.Equal(found, want) {
		t.Errorf("findings = %v, want %v (%q)", found, want, e.Warnings)
	}
}
