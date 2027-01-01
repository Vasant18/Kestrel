package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
)

func TestWrongInputs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, path := range []string{"/api/findings", "/api/resources", "/api/identities", "/api/alerts", "/api/sources", "/api/workspaces"} {
		for _, query := range []string{"limit=0", "limit=-1", "limit=x", "offset=-1", "offset=x"} {
			if got := f.as("admin", "GET", path+"?"+query).Code; got != http.StatusBadRequest {
				t.Errorf("%s?%s = %d", path, query, got)
			}
		}
		page := get[struct{ Total, Limit, Offset int }](f, "admin", path+"?limit=999999&offset=99999999")
		if page.Limit != maxLimit || page.Total < 1 || page.Offset != 99999999 {
			t.Errorf("%s: %+v", path, page)
		}
	}
	for target, want := range map[string]int{
		"/api/findings?state=gone": 400, "/api/identities?filter=all": 400, "/api/compliance?framework=nope": 404,
		"/api/finding": 404, "/api/resource?id=": 404, "/api/graph?finding=nope": 404,
		"/api/findings?workspace=../../x": 200, // an admin may ask; there is nothing there
	} {
		if got := f.as("admin", "GET", target).Code; got != want {
			t.Errorf("%s = %d, want %d", target, got, want)
		}
	}
}

func TestTheViews(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	overview := get[overviewResponse](f, "va", "/api/overview")
	if overview.TakenAt == nil || overview.Open["CRITICAL"] != 1 || overview.Open["HIGH"] != 1 || overview.OpenTotal != 2 ||
		overview.Sources != 1 || len(overview.Newest) != 2 || !overview.Newest[0].New || len(overview.Cuts) == 0 {
		t.Errorf("overview %+v", overview)
	}
	found := get[findingsResponse](f, "va", "/api/findings?severity=HIGH")
	if found.Total != 1 || found.OpenTotal != 2 || found.Findings[0].RuleID != "T-S3-001" || found.Nodes[f.alpha.bucket].Label != "alpha-bucket" {
		t.Errorf("findings %+v", found)
	}
	for query, want := range map[string]int{
		"q=alpha-WEB": 1, "q=nothing-like-it": 0, "category=storage": 1, "category=attack-path": 1,
		"paths=1": 1, "source=aws:111122223333": 2, "source=aws:999988887777": 0, "state=accepted": 0, "limit=1&offset=1": 2,
	} {
		if got := get[findingsResponse](f, "va", "/api/findings?"+query).Total; got != want {
			t.Errorf("%s: %d, want %d", query, got, want)
		}
	}
	drawing := get[graphResponse](f, "va", "/api/graph?finding="+url.QueryEscape(f.alpha.pathID))
	var chain []string
	for _, l := range drawing.Chain {
		step := l.Label
		if l.Via != nil {
			step = string(l.Via.Edge) + " " + step
		}
		for _, w := range l.Weaknesses {
			step += " [" + w.Label + "]"
		}
		chain = append(chain, step)
	}
	want := []string{"Internet", "EXPOSES alpha-web [CVE-2026-alpha]", "RUNS_AS alpha-role", "CAN_READ alpha-bucket"}
	if !slices.Equal(chain, want) {
		t.Errorf("chain %q, want %q", chain, want)
	}

	resources := get[struct {
		Resources []resourceRow
		Total     int
		Types     []count
	}](f, "va", "/api/resources?type=BUCKET")
	if resources.Total != 1 || resources.Resources[0].Public != yes || resources.Resources[0].Exposed != "" || resources.Resources[0].Findings != 2 || len(resources.Types) != 4 {
		t.Errorf("resources %+v", resources)
	}
	identities := get[struct {
		Identities []identityRow
		All        int
		Counts     map[string]tally
	}](f, "va", "/api/identities")
	if identities.All != 1 || identities.Identities[0].Admin != no || identities.Identities[0].Escalates != unknown ||
		identities.Identities[0].MFA != unknown || identities.Counts["escalates"] != (tally{Unknown: 1}) || identities.Counts["admin"] != (tally{}) {
		t.Errorf("identities %+v", identities)
	}
	// What could not be judged is not filtered away as a no.
	for filter, want := range map[string]int{"admin": 0, "escalates": 1, "external": 1, "unused": 1} {
		got := get[struct{ Total int }](f, "va", "/api/identities?filter="+filter)
		if got.Total != want {
			t.Errorf("filter %s: %d, want %d", filter, got.Total, want)
		}
	}
	report := get[complianceResponse](f, "va", "/api/compliance?framework=cis-aws-5.0.0")
	if report.Report == nil || report.Report.Covered != 1 || report.Report.Total < 2 || report.Report.Counts["fail"] != 1 || len(report.Frameworks) < 2 {
		t.Errorf("report %+v", report.Report)
	}
	if got := get[complianceResponse](f, "va", "/api/compliance"); got.Report != nil || len(got.Frameworks) < 2 {
		t.Errorf("without a framework %+v", got)
	}
	sources := get[struct {
		Sources []sourceRow
		Total   int
	}](f, "va", "/api/sources")
	if sources.Total != 1 || !sources.Sources[0].Complete || sources.Sources[0].Old || sources.Sources[0].Nodes != 5 {
		t.Errorf("sources %+v", sources)
	}
	f.clock.advance(8 * 24 * time.Hour)
	f.signIn("va")
	if old := get[overviewResponse](f, "va", "/api/overview"); !slices.Equal(old.Gaps.Old, []string{"aws alpha-account"}) {
		t.Errorf("a week later %+v", old.Gaps)
	}
}

// A new scan shows after its evaluation, so the graph that is kept must not
// outlive the evaluation it was built for.
func TestTheGraphFollowsNewScans(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if got := get[overviewResponse](f, "va", "/api/overview"); got.OpenTotal != 2 {
		t.Fatal(got.OpenTotal)
	}
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	scan.Nodes = append(scan.Nodes, model.Node{ID: "bucket:aws:111122223333/late", Type: model.NodeBucket, Label: "late-bucket"})
	f.push("/api/ingest/scan", f.tokens["alpha"], scan, http.StatusAccepted)
	f.hub.Wait()
	got := get[struct{ Total int }](f, "va", "/api/resources?q=late-bucket")
	after := get[overviewResponse](f, "va", "/api/overview")
	// The new bucket says nothing about being public: unknown, and incomplete.
	if got.Total != 1 || after.Complete || after.Gaps.Rules != 1 || len(after.Warnings) == 0 {
		t.Errorf("resources %d, overview complete=%v gaps %+v", got.Total, after.Complete, after.Gaps)
	}
}

func TestAFailedEvaluationIsNotShownAsComplete(t *testing.T) {
	t.Parallel()
	broken := false
	f := newFixture(t, func(_ *Options, ho *hub.Options) {
		judge := ho.Judge
		ho.Judge = func(scans []model.Scan, at time.Time) *graph.Evaluation {
			if broken {
				panic("broken")
			}
			return judge(scans, at)
		}
	})
	broken = true
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	f.push("/api/ingest/scan", f.tokens["alpha"], scan, http.StatusAccepted)
	f.hub.Wait()
	for _, path := range []string{"/api/overview", "/api/findings", "/api/sources"} {
		var got head
		if err := json.Unmarshal(f.as("va", "GET", path).Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Complete || !got.Stale {
			t.Errorf("%s: %+v", path, got)
		}
	}
}

func TestHostileStringsDoNotReachThePage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const hidden = "\u202e\u200b\u009b\u007f\x1b\x00\b\f\u2028\ufeff"
	scan, id := tenantScan("alpha", "111122223333", f.clock.now())
	id.machine = "machine:aws:111122223333/x\u202ey"
	nasty := "<script>alert(1)</script>" + hidden + " \\u202e"
	scan.Nodes = append(scan.Nodes, model.Node{ID: id.machine, Type: model.NodeMachine, Label: nasty,
		Properties: map[string]any{model.PropExposureReason: nasty, model.PropTags: []string{"k=" + nasty}}})
	scan.Warnings = []string{"warning " + nasty}
	f.push("/api/ingest/scan", f.tokens["alpha"], scan, http.StatusAccepted)
	f.push("/api/ingest/alerts", f.tokens["alpha"], map[string]any{"alerts": []model.EnrichedAlert{{RuleID: "RT", Severity: "LOW", Message: nasty, BlastRadius: []string{nasty}}}}, http.StatusAccepted)
	f.hub.Wait()
	shown := strings.ReplaceAll(id.machine, "\u202e", "?")
	for _, path := range []string{"/api/overview", "/api/findings?state=all", "/api/resources", "/api/resource?id=" + url.QueryEscape(shown), "/api/alerts", "/api/sources"} {
		w := f.as("va", "GET", path)
		body := w.Body.String()
		if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("%s: %d %s", path, w.Code, body)
		}
		if strings.ContainsAny(body, hidden) || strings.Contains(body, "<script>") {
			t.Errorf("%s: %q", path, body)
		}
		var decoded any
		if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		walk(decoded, func(s string) {
			if strings.ContainsAny(s, hidden) {
				t.Errorf("%s: a string decodes to a hidden character: %q", path, s)
			}
		})
	}
}

func walk(v any, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case []any:
		for _, e := range v {
			walk(e, f)
		}
	case map[string]any:
		for k, e := range v {
			f(k)
			walk(e, f)
		}
	}
}
