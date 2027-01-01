package notify

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func cloudFindings() []model.Finding {
	return []model.Finding{
		{
			ID: "PATH-001:aaaaaaaaaaaa", RuleID: "PATH-001", Severity: model.SeverityCritical, Title: "Machine can read data",
			Description: "A path.", Path: []string{model.InternetID, "machine:aws:i-1", "data:pii"}, Category: "storage",
			Resource: "machine:aws:i-1", ResourceLabel: "web", ResourceType: model.NodeMachine, Source: "aws:111122223333",
			Fix: "Close the port.", Conditional: true,
			Controls: map[string][]string{"soc2": {"CC6.1"}, "cis-aws-5.0.0": {"5.3"}},
		},
		{
			ID: "AWS-S3-001:bbbbbbbbbbbb", RuleID: "AWS-S3-001", Severity: model.SeverityHigh, Title: "Bucket is open",
			Resource: "bucket:aws:arn:aws:s3:::assets", ResourceLabel: "assets", ResourceType: model.NodeBucket,
			Path: []string{"bucket:aws:arn:aws:s3:::assets"}, Fix: "Block public access.",
		},
		{
			ID: "AWS-S3-001:cccccccccccc", RuleID: "AWS-S3-001", Severity: model.SeverityHigh, Title: "Bucket is open",
			Resource: "bucket:aws:arn:aws:s3:::site", ResourceLabel: "site", ResourceType: model.NodeBucket,
			Accepted: "public website",
		},
		{
			ID: "IAC-001:dddddddddddd", RuleID: "IAC-001", Severity: model.SeverityLow, Title: "Weak setting",
			Resource: "code_issue:code:repo/1", ResourceLabel: "main.tf", ResourceType: model.NodeCodeIssue,
		},
	}
}

func TestTerminalShowsFixCategoryCutsAndAccepted(t *testing.T) {
	var b bytes.Buffer
	term := &Terminal{W: &b, Complete: true, Labels: map[string]string{"data:pii": "personal data", model.InternetID: model.InternetLabel},
		Notes: []string{"signed in as x", hostile},
		Cuts:  []Cut{{Type: model.EdgeCanRead, From: "app role", To: hostile, Ends: 2}, {Type: model.EdgeExposes, From: "Internet", To: "web", Ends: 1}}}
	if err := term.SendFindings(context.Background(), cloudFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	assertPrintable(t, out)
	for _, want := range []string{
		"Kestrel: 3 findings (1 critical, 1 high, 1 low), scan complete\nsigned in as x\n",
		"== CRITICAL ==", "== HIGH ==", "== LOW ==",
		"Machine can read data (conditional)", "conditional: this holds only if",
		"category: storage  resource: web (machine)", "path: Internet -> machine:aws:i-1 -> personal data",
		"fix: Close the port.", "remove CAN_READ from app role to x?[2J", "ends 2 findings", "ends 1 finding\n",
		"Accepted by an exception, not counted: 1\n  HIGH      AWS-S3-001  site  (reason: public website)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// The accepted one is not among the open ones.
	before, _, _ := strings.Cut(out, "Accepted by an exception")
	if strings.Contains(before, "resource: site") {
		t.Errorf("an accepted finding is listed as open:\n%s", out)
	}

	b.Reset()
	term.Cuts, term.Limit = nil, 1
	if err := term.SendFindings(context.Background(), cloudFindings()); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); strings.Contains(out, "AWS-S3-001  Bucket") || !strings.Contains(out, "... 2 more not shown: 2 findings (1 high, 1 low)") {
		t.Errorf("limit:\n%s", out)
	}
}

func TestTerminalCleansEveryFieldOfAFinding(t *testing.T) {
	f := model.Finding{
		ID: hostile, RuleID: hostile, Severity: hostile, Title: hostile, Description: hostile, Category: hostile,
		Resource: hostile, ResourceLabel: hostile, ResourceType: model.NodeType(hostile), Fix: hostile,
		Path: []string{hostile, hostile},
	}
	accepted := f
	accepted.Accepted = hostile
	unnamed := accepted
	unnamed.ResourceLabel = ""
	var b bytes.Buffer
	term := &Terminal{W: &b, Empty: hostile, Complete: true}
	for _, findings := range [][]model.Finding{{f, accepted, unnamed}, {accepted}} {
		if err := term.SendFindings(context.Background(), findings); err != nil {
			t.Fatal(err)
		}
	}
	assertPrintable(t, b.String())
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, "y<!channel>") {
			t.Errorf("a hostile value started a line: %q", line)
		}
	}
}

func TestTerminalEmptySentence(t *testing.T) {
	accepted := cloudFindings()[2:3]
	for _, tt := range []struct {
		complete bool
		empty    string
		want     string
	}{
		{true, "", "Nothing found."},
		{true, "No containers were running.", "No containers were running."},
		{false, "No containers were running.", "not a clean result"},
	} {
		var b bytes.Buffer
		err := (&Terminal{W: &b, Complete: tt.complete, Empty: tt.empty}).SendFindings(context.Background(), accepted)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) || !strings.Contains(b.String(), "0 findings") {
			t.Errorf("%+v:\n%s", tt, b.String())
		}
		if !tt.complete && strings.Contains(b.String(), "No containers were running.") {
			t.Errorf("an incomplete scan says it found nothing:\n%s", b.String())
		}
	}
}

func activityAlert() model.EnrichedAlert {
	no, yes := false, true
	return model.EnrichedAlert{
		RuleID: "CLOUD-AWS-004", Severity: "HIGH", Message: hostile, Source: "aws:111122223333",
		Event: model.RuntimeEvent{Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		Activity: &model.ActivityEvent{
			Provider: "aws", Account: "111122223333", Region: "us-east-1", Action: "signin.amazonaws.com:ConsoleLogin",
			Actor: hostile, ActorKind: "user", SourceAddress: "192.0.2.7", UserAgent: hostile, Target: hostile,
			Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Succeeded: &yes, MFA: &no, Root: &yes,
		},
		BlastRadius: []string{"ADMIN"},
	}
}

func TestActivityAlerts(t *testing.T) {
	var b bytes.Buffer
	if err := (&Terminal{W: &b}).SendAlert(context.Background(), activityAlert()); err != nil {
		t.Fatal(err)
	}
	w, bodies := receiver(t, nil)
	w.kind = kindSlack
	if err := w.SendAlert(context.Background(), activityAlert()); err != nil {
		t.Fatal(err)
	}
	chat := chatText(t, bodies()[0], "text")
	for _, out := range []string{b.String(), chat} {
		assertPrintable(t, out)
		for _, want := range []string{"2026-01-02T03:04:05Z", "CLOUD-AWS-004", "actor: x?[2J", "root: yes",
			"action: signin.amazonaws.com:ConsoleLogin", "result: succeeded", "from: 192.0.2.7", "mfa: no",
			"account: 111122223333", "region: us-east-1", "blast radius: ADMIN"} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		for _, not := range []string{"container:", "pid:", "anonymous"} {
			if strings.Contains(out, not) {
				t.Errorf("output has %q:\n%s", not, out)
			}
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "y<!channel>") || strings.HasPrefix(line, "y&lt;") {
				t.Errorf("a hostile value started a line: %q", line)
			}
		}
	}
}

func TestSARIFLocationsRulesAndSuppressions(t *testing.T) {
	var b bytes.Buffer
	s := &SARIF{W: &b, Complete: false, Properties: map[string]map[string]any{
		"code_issue:code:repo/1": {model.PropFile: "../../etc/./a:b c/main.tf", model.PropLine: 12},
	}}
	if err := s.SendFindings(context.Background(), cloudFindings()); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.Invocations[0].ExecutionSuccessful || len(run.Invocations[0].Notifications) != 1 {
		t.Errorf("an incomplete scan: %+v", run.Invocations[0])
	}
	uris := []string{"resources/machine/web", "resources/bucket/assets", "resources/bucket/site", "etc/a%3Ab%20c/main.tf"}
	for i, want := range uris {
		got := run.Results[i].Locations[0].PhysicalLocation
		if got.ArtifactLocation.URI != want {
			t.Errorf("result %d: uri %q, want %q", i, got.ArtifactLocation.URI, want)
		}
	}
	if line := run.Results[3].Locations[0].PhysicalLocation.Region.StartLine; line != 12 {
		t.Errorf("line = %d", line)
	}
	rule := run.Tool.Driver.Rules[0]
	if rule.Help == nil || rule.Help.Text != "Close the port." || rule.Properties.Controls["soc2"][0] != "CC6.1" ||
		strings.Join(rule.Properties.Tags, " ") != "security storage cis-aws-5.0.0/5.3 soc2/CC6.1" {
		t.Errorf("rule = %+v", rule)
	}
	if run.Results[1].Suppressions != nil || run.Results[2].Suppressions[0].Justification != "public website" {
		t.Errorf("suppressions: %+v %+v", run.Results[1].Suppressions, run.Results[2].Suppressions)
	}
	if run.Results[0].Properties["conditional"] != true {
		t.Error("the conditional finding is not marked")
	}
	// The same finding keeps its fingerprint, and two findings differ.
	a, c := run.Results[1].PartialFingerprints, run.Results[2].PartialFingerprints
	if a["kestrelFindingId/v1"] != "AWS-S3-001:bbbbbbbbbbbb" || a["primaryLocationLineHash"] == c["primaryLocationLineHash"] {
		t.Errorf("fingerprints: %v %v", a, c)
	}
}

func TestSARIFManyControlsStayWithinTags(t *testing.T) {
	ids := make([]string, 60)
	for i := range ids {
		ids[i] = "x"
	}
	r := sarifRuleOf("A", model.Finding{Controls: map[string][]string{"soc2": ids}})
	if len(r.Properties.Tags) != maxTags {
		t.Errorf("%d tags", len(r.Properties.Tags))
	}
}

func TestCSV(t *testing.T) {
	findings := cloudFindings()
	findings[0].Title = "=HYPERLINK(\"http://example.com\")"
	findings[0].ResourceLabel = "  +SUM(1)"
	findings[1].ResourceLabel = "\tcmd"
	findings[1].Description = "\r@x" + hostile
	var b bytes.Buffer
	c := &CSV{W: &b, Warnings: []string{"-denied"}}
	if err := c.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, b.String())
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(rows) != 6 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	for _, row := range rows {
		for _, v := range row {
			if v != "" && strings.ContainsAny(v[:1], "=+-@\t\r ") && strings.ContainsAny(strings.TrimLeft(v, " ")[:1], "=+-@") {
				t.Errorf("a cell starts a formula: %q", v)
			}
		}
	}
	for _, tt := range []struct {
		row  int
		name string
		want string
	}{
		{1, "title", `'=HYPERLINK("http://example.com")`},
		{1, "resource_label", "'  +SUM(1)"},
		{1, "controls", "cis-aws-5.0.0: 5.3; soc2: CC6.1"},
		{1, "path", "internet -> machine:aws:i-1 -> data:pii"},
		{1, "conditional", "true"},
		{2, "resource_label", "'?cmd"},
		{3, "accepted", "public website"},
		{5, "rule_id", "incomplete"},
		{5, "title", "'-denied"},
	} {
		if got := rows[tt.row][col[tt.name]]; got != tt.want {
			t.Errorf("row %d %s = %q, want %q", tt.row, tt.name, got, tt.want)
		}
	}
	if !strings.HasPrefix(rows[2][col["description"]], "'?@x") {
		t.Errorf("description = %q", rows[2][col["description"]])
	}

	b.Reset()
	if err := (&CSV{W: &b, Complete: true}).SendFindings(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") != 1 {
		t.Errorf("%q", b.String())
	}
	if err := c.SendAlert(context.Background(), activityAlert()); err == nil {
		t.Error("CSV accepted an alert")
	}
}

// The fields the SARIF 2.1.0 schema requires of each object Kestrel writes, by
// where the object is.
var sarifRequired = map[string][]string{
	"":                            {"version", "runs"},
	"runs":                        {"tool"},
	"runs.tool":                   {"driver"},
	"runs.tool.driver":            {"name"},
	"runs.tool.driver.rules":      {"id"},
	"runs.tool.driver.rules.help": {"text"},
	"runs.tool.driver.rules.shortDescription":             {"text"},
	"runs.invocations":                                    {"executionSuccessful"},
	"runs.invocations.toolExecutionNotifications":         {"message"},
	"runs.invocations.toolExecutionNotifications.message": {"text"},
	"runs.results":                                             {"message"},
	"runs.results.message":                                     {"text"},
	"runs.results.suppressions":                                {"kind"},
	"runs.results.locations.physicalLocation":                  {"artifactLocation"},
	"runs.results.locations.physicalLocation.artifactLocation": {"uri"},
	"runs.results.locations.physicalLocation.region":           {"startLine"},
}

func TestSARIFHasTheRequiredFields(t *testing.T) {
	findings := cloudFindings()
	for _, s := range []struct {
		sarif    SARIF
		findings []model.Finding
	}{{SARIF{Warnings: []string{"w"}}, findings}, {SARIF{Complete: true}, nil}, {SARIF{}, []model.Finding{{}}}} {
		var b bytes.Buffer
		s.sarif.W = &b
		if err := s.sarif.SendFindings(context.Background(), s.findings); err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		var walk func(at string, v any)
		walk = func(at string, v any) {
			switch v := v.(type) {
			case []any:
				for _, e := range v {
					walk(at, e)
				}
			case map[string]any:
				for _, name := range sarifRequired[at] {
					if _, ok := v[name]; !ok {
						t.Errorf("%q lacks %s: %v", at, name, v)
					}
				}
				for name, e := range v {
					walk(strings.TrimPrefix(at+"."+name, "."), e)
				}
			}
		}
		walk("", doc)
	}
}

func TestTerminalCleansEveryFieldOfAnAlert(t *testing.T) {
	var b bytes.Buffer
	term := &Terminal{W: &b, Complete: true, Cuts: []Cut{{Type: model.EdgeType(hostile), From: hostile, To: hostile, Ends: 1}}}
	if err := term.SendFindings(context.Background(), []model.Finding{{RuleID: "R", Severity: "high"}}); err != nil {
		t.Fatal(err)
	}
	alert := model.EnrichedAlert{
		RuleID: hostile, Severity: hostile, Message: hostile, Action: hostile,
		Event: model.RuntimeEvent{ContainerName: hostile, ContainerID: hostile, Filename: hostile},
	}
	unnamed := alert
	unnamed.Event.ContainerName = ""
	for _, a := range []model.EnrichedAlert{alert, unnamed} {
		if err := term.SendAlert(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	assertPrintable(t, b.String())
}
