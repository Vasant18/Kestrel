package gcp

// What is only partly answered is a gap, never a clean result.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestPartialAnswers(t *testing.T) {
	for what, test := range map[string]struct{ key, body, warning string }{
		"functions": {
			"GET cloudfunctions.googleapis.com/v2/projects/demo-project/locations/-/functions",
			`{"functions":[],"unreachable":["projects/demo-project/locations/europe-west9"]}`, "cloudfunctions.functions.list"},
		"datasets": {
			"GET bigquery.googleapis.com/bigquery/v2/projects/demo-project/datasets",
			`{"datasets":[],"unreachable":["europe-west9"]}`, "bigquery.datasets.get"},
		"Firestore": {
			"GET firestore.googleapis.com/v1/projects/demo-project/databases",
			`{"databases":[],"unreachable":["projects/demo-project/locations/europe-west9"]}`, "datastore.databases.list"},
		"Spanner": {
			"GET spanner.googleapis.com/v1/projects/demo-project/instances",
			`{"instances":[],"unreachable":["projects/demo-project/instances/far"]}`, "spanner.instances.list"},
		"Cloud SQL": {
			"GET sqladmin.googleapis.com/v1/projects/demo-project/instances",
			`{"items":[],"warnings":[{"code":"REGION_UNREACHABLE","region":"europe-west9"}]}`, "cloudsql.instances.list"},
		"notebooks": {
			"GET notebooks.googleapis.com/v2/projects/demo-project/locations/-/instances",
			`{"unreachable":["projects/demo-project/locations/europe-west9-a"]}`, "notebooks.instances.list"},
	} {
		f := NewFake(t)
		f.Set(test.key, 200, test.body)
		g := scanFake(t, f)
		if g.Complete || !warned(g.Warnings, test.warning) {
			t.Errorf("%s: complete %v, warnings %q", what, g.Complete, g.Warnings)
		}
		if n := count(g.Warnings, test.warning); n > 1 {
			t.Errorf("%s: told %d times", what, n)
		}
	}
	// Another warning of Cloud SQL does not say that something is missing.
	f := NewFake(t)
	f.Set("GET sqladmin.googleapis.com/v1/projects/demo-project/instances", 200, `{"warnings":[{"code":"COMPROMISED_CREDENTIALS"}]}`)
	if g := scanFake(t, f); !g.Complete {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func count(warnings []string, part string) (n int) {
	for _, w := range warnings {
		if strings.Contains(w, part) {
			n++
		}
	}
	return n
}

// A policy of a region can refuse or allow what the rules of the network say.
func TestRegionalFirewallPolicy(t *testing.T) {
	const list = "GET " + c + "/regions/us-central1/firewallPolicies"
	policy := items(`{"name":"regional","associations":[{"attachmentTarget":"` + self + `/global/networks/default"}]}`)
	f := NewFake(t)
	f.Set(list, 200, policy)
	f.Set("GET "+c+"/global/firewalls", 200, `{}`)
	g := scanFake(t, f)
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: nil})
	if !warned(g.Warnings, "firewall policies", "not judged") {
		t.Errorf("warnings %q", g.Warnings)
	}

	f = NewFake(t)
	f.Set(list, 200, policy)
	g = scanFake(t, f)
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: true})
	for _, e := range g.Edges {
		if e.Type == model.EdgeExposes && e.To == machineNode+"web-1" && !model.Bool(e.Properties, model.PropConditional) {
			t.Error("the edge does not say that a policy may refuse it")
		}
	}

	// A policy of another region's network, or of another network, is not this one's.
	f = NewFake(t)
	f.Set(list, 200, items(`{"name":"other","associations":[{"attachmentTarget":"`+self+`/global/networks/other"}]}`))
	f.Set("GET "+c+"/global/firewalls", 200, `{}`)
	scanFake(t, f).has(machineNode+"web-1", map[string]any{model.PropExposed: false})

	f = NewFake(t)
	f.Set(list, 403, denied)
	g = scanFake(t, f)
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: nil, model.PropOpenPorts: nil})
	if !warned(g.Warnings, "compute.regionFirewallPolicies.list", "denied") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func TestAuditLogThatIsOff(t *testing.T) {
	f := NewFake(t)
	f.Set("POST logging.googleapis.com/v2/entries:list", 403, disabled("projects/111122223333"))
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	if events, warnings, err := col.Events(context.Background(), time.Now()); err == nil && len(warnings) == 0 {
		t.Errorf("%d events and nothing said", len(events))
	}

	// A service that does not answer does not say there is no sink.
	f = NewFake(t)
	f.Set("GET logging.googleapis.com/v2/projects/demo-project/sinks", 403, disabled("projects/111122223333"))
	g := scanFake(t, f)
	g.has(projectNode, map[string]any{model.PropGCPSinkAll: nil})
	if !warned(g.Warnings, "logging.sinks.list", "not turned on") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func TestBackendOfAnotherProject(t *testing.T) {
	const host = "https://www.googleapis.com/compute/v1/projects/other-project/global/"
	for _, path := range []string{"backendServices/shared", "backendBuckets/assets"} {
		f := NewFake(t)
		f.Set("GET "+c+"/aggregated/urlMaps", 200, scoped_("global", "urlMaps",
			`{"selfLink":"`+self+`/global/urlMaps/web-map","defaultService":"`+host+path+`"}`))
		g := scanFake(t, f)
		if !warned(g.Warnings, "projects/other-project/global/"+path, "was not read") {
			t.Errorf("%s: warnings %q", path, g.Warnings)
		}
	}
}

func TestSpannerInstancesLeftOut(t *testing.T) {
	old := maxSpannerInstances
	maxSpannerInstances = 1
	defer func() { maxSpannerInstances = old }()
	f := NewFake(t)
	f.Set("GET spanner.googleapis.com/v1/projects/demo-project/instances", 200,
		`{"instances":[{"name":"projects/demo-project/instances/ledger"},{"name":"projects/demo-project/instances/second"}]}`)
	g := scanFake(t, f)
	if g.Complete || !warned(g.Warnings, "Spanner", "2") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

// Every warning names the provider once.
func TestWarningPrefix(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+c+"/global/firewallPolicies", 200, items(`{"name":"p","associations":[{"attachmentTarget":"`+self+`/global/networks/default"}]}`))
	f.Set("GET "+c+"/aggregated/instanceGroupManagers", 200, `{}`)
	f.Set("GET "+c+"/aggregated/instances", 200, `{"unreachables":["zones/europe-west9-a"],`+fixture["GET "+c+"/aggregated/instances"][1:])
	f.Set("GET "+crmBase+"projects/demo-project", 403, denied)
	g := scanFake(t, f)
	if len(g.Warnings) < 4 {
		t.Fatalf("warnings %q", g.Warnings)
	}
	for _, w := range g.Warnings {
		if !strings.HasPrefix(w, "gcp: ") || strings.Count(w, "gcp: ") != 1 {
			t.Errorf("%q", w)
		}
	}
}
