package gcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	machineNode = "machine:gcp://compute.googleapis.com/projects/demo-project/zones/us-central1-a/instances/"
	bucketNode  = "bucket:gcp://storage.googleapis.com/projects/_/buckets/"
	projectNode = "account:gcp://cloudresourcemanager.googleapis.com/projects/demo-project"
	saNode      = "identity:gcp://iam.googleapis.com/projects/-/serviceAccounts/"
)

type graphOf struct {
	t *testing.T
	*model.Scan
}

func scanFake(t *testing.T, f *Fake) graphOf {
	t.Helper()
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := col.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return graphOf{t, scan}
}

// node merges what the scan holds about an id, as the builder already did.
func (g graphOf) node(id string) model.Node {
	g.t.Helper()
	for _, n := range g.Nodes {
		if n.ID == id {
			return n
		}
	}
	g.t.Errorf("no node %s", id)
	return model.Node{Properties: map[string]any{}}
}

func (g graphOf) edges(from string, typ model.EdgeType) []string {
	var out []string
	for _, e := range g.Edges {
		if e.From == from && e.Type == typ {
			to := e.To
			if model.Bool(e.Properties, model.PropConditional) {
				to += "?"
			}
			out = append(out, to)
		}
	}
	slices.Sort(out)
	return out
}

// has checks properties of a node; nil means the property must be absent.
func (g graphOf) has(id string, want map[string]any) {
	g.t.Helper()
	n := g.node(id)
	for k, v := range want {
		got, ok := n.Properties[k]
		if v == nil {
			if ok {
				g.t.Errorf("%s: %s = %v, want it unknown", id, k, got)
			}
			continue
		}
		if fmt.Sprint(got) != fmt.Sprint(v) || !ok {
			g.t.Errorf("%s: %s = %v, want %v", id, k, got, v)
		}
	}
}

func warned(warnings []string, parts ...string) bool {
	return slices.ContainsFunc(warnings, func(w string) bool {
		for _, p := range parts {
			if !strings.Contains(w, p) {
				return false
			}
		}
		return true
	})
}

func TestScanProperties(t *testing.T) {
	g := scanFake(t, NewFake(t))
	if g.Source != (model.Source{Kind: "gcp", ID: "demo-project", Label: "Demo"}) {
		t.Errorf("source %+v", g.Source)
	}
	g.has(projectNode, map[string]any{
		model.PropGCPSinkAll: false, model.PropGCPDataAccessLogs: true, model.PropGCPConsumerMembers: 1,
		model.PropGCPActAsMembers: 1, model.PropGCPBasicMembers: 2, model.PropGCPProjectSSHKeys: true, model.PropGCPOSLogin: false,
	})
	g.has(machineNode+"web-1", map[string]any{
		model.PropInstanceID: "gcp:demo-project/us-central1-a/web-1", model.PropExposed: true,
		model.PropOpenPorts: []string{"tcp/22", "tcp/80", "tcp/443"}, model.PropPublicIP: "203.0.113.10",
		model.PropGCPSerialPort: true, model.PropGCPOSLogin: false, model.PropGCPBlockSSHKeys: false,
		model.PropGCPSecureBoot: false, model.PropGCPVTPM: true, model.PropGCPDefaultSA: false, model.PropGCPFullScope: true,
		model.PropRegion: "us-central1", model.PropAccount: "demo-project",
	})
	g.has(machineNode+"batch-1", map[string]any{
		model.PropExposed: false, model.PropPublicEndpoint: false, model.PropGCPDefaultSA: true, model.PropGCPFullScope: false,
	})
	g.has(bucketNode+"demo-public-site", map[string]any{
		model.PropPublic: true, model.PropGCPPublicWrite: false, model.PropExposed: true, model.PropVersioned: false,
		model.PropCustomerKey: false, model.PropDataScan: nil,
	})
	g.has(bucketNode+"demo-private-data", map[string]any{
		model.PropPublic: false, model.PropPublicAccessBlock: true, model.PropCustomerKey: true, model.PropLogging: true,
	})
	g.has(saNode+webAccount, map[string]any{
		model.PropSignInName: webAccount, model.PropAdmin: false, model.PropEscalates: false, model.PropGCPUserKeys: 1,
		model.PropFederatedSubjects: []string{"demo-project.svc.id.goog system:serviceaccount:shop:api"},
		model.PropGCPPoolWideTrust:  false, model.PropAssumableByAnyone: false, model.PropStub: nil,
	})
	g.has(saNode+defaultAccount, map[string]any{model.PropEscalates: true, model.PropAdmin: false, model.PropGCPDefaultSA: true})
	g.has("identity:gcp:user:owner@example.com", map[string]any{model.PropAdmin: true, model.PropEscalates: false})
	g.has("identity:gcp:user:someone@gmail.com", map[string]any{model.PropExternal: true, model.PropAdmin: false})
	g.has("database:gcp://sqladmin.googleapis.com/projects/demo-project/instances/orders", map[string]any{
		model.PropExposed: true, model.PropOpenPorts: []string{"tcp/5432"}, model.PropTLSRequired: false, model.PropBackup: false, model.PropEngine: "postgres",
	})
	g.has("database:gcp://bigquery.googleapis.com/projects/demo-project/datasets/analytics", map[string]any{model.PropPublic: true})
	g.has("cluster:gcp://container.googleapis.com/projects/demo-project/locations/us-central1/clusters/prod", map[string]any{
		model.PropExposed: true, model.PropGCPWorkloadIdentity: true, model.PropGCPMetadataServer: true, model.PropGCPDefaultSA: true,
		model.PropEndpoint: "198.51.100.40", model.PropNetworkPolicy: false, model.PropCustomerKey: false, model.PropAutoUpdate: true,
	})
	g.has("workload:gcp://run.googleapis.com/projects/demo-project/locations/us-central1/services/api", map[string]any{
		model.PropExposed: true, model.PropPublic: true, model.PropImage: "us-docker.pkg.dev/demo-project/app/api:1.0",
		model.PropGCPServiceAccount: defaultAccount,
	})
	// The run.invoker role was not given, so only the signed may call it.
	g.has("function:gcp://cloudfunctions.googleapis.com/projects/demo-project/locations/us-central1/functions/thumb", map[string]any{
		model.PropExposed: false, model.PropPublic: false, model.PropTLSRequired: false,
	})
	g.has("snapshot:gcp://compute.googleapis.com/projects/demo-project/global/images/golden", map[string]any{model.PropPublic: true})
	g.has("key:gcp://cloudkms.googleapis.com/projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k", map[string]any{
		model.PropRotation: false, model.PropPublic: false,
	})
	g.has("queue:gcp://pubsub.googleapis.com/projects/demo-project/subscriptions/worker", map[string]any{
		model.PropGCPPushHTTPS: false, model.PropGCPPushAuth: false,
	})
	g.has("load_balancer:gcp://compute.googleapis.com/projects/demo-project/global/forwardingRules/web-https", map[string]any{
		model.PropExposed: true, model.PropMinTLS: 1.0, model.PropTLSRequired: true, model.PropOpenPorts: []string{"tcp/443"},
	})

	// What the project lists is in it, also when something named it first.
	contained := g.edges(projectNode, model.EdgeContains)
	for _, id := range []string{saNode + webAccount, saNode + defaultAccount, bucketNode + "demo-private-data", machineNode + "web-1"} {
		if !slices.Contains(contained, id) {
			t.Errorf("the project does not contain %s", id)
		}
	}

	// Secrets are named, by variable and never by value.
	for resource, names := range map[string][]string{
		machineNode + "web-1": {"API_TOKEN", "AWS_ACCESS_KEY_ID", "db-password"},
		"workload:gcp://run.googleapis.com/projects/demo-project/locations/us-central1/services/api": {"DB_PASSWORD"},
	} {
		var want []string
		for _, n := range names {
			want = append(want, model.SecretNodeID(resource, n))
		}
		slices.Sort(want)
		if got := g.edges(resource, model.EdgeHasSecret); !slices.Equal(got, want) {
			t.Errorf("%s: secrets %q", resource, got)
		}
	}
	if got := g.node(model.SecretNodeID(machineNode+"web-1", "AWS_ACCESS_KEY_ID")).Properties[model.PropKeyID]; got != fakeKeyID {
		t.Errorf("the public id of a found key: %v", got)
	}

	// The default account with read-only storage scopes is not the whole account.
	limited := "identity:gcp://iam.googleapis.com/projects/-/serviceAccounts/" + defaultAccount + "#scopes=devstorage.read_only"
	if got := g.edges(machineNode+"batch-1", model.EdgeRunsAs); !slices.Equal(got, []string{limited}) {
		t.Errorf("batch-1 runs as %q", got)
	}
	if got := g.edges(limited, model.EdgeCanRead); !slices.Contains(got, bucketNode+"demo-private-data") && len(got) == 0 {
		t.Errorf("the limited identity reads %q", got)
	}
	for _, typ := range []model.EdgeType{model.EdgeCanWrite, model.EdgeControls, model.EdgeCanAssume} {
		if got := g.edges(limited, typ); got != nil {
			t.Errorf("the limited identity: %s %q", typ, got)
		}
	}
	if got := g.edges(saNode+defaultAccount, model.EdgeControls); !slices.Equal(got, []string{projectNode}) {
		t.Errorf("the default account controls %q", got)
	}
	if got := g.edges(saNode+webAccount, model.EdgeCanRead); !slices.Contains(got, "secret_store:gcp://secretmanager.googleapis.com/projects/111122223333/secrets/db") {
		t.Errorf("web reads %q", got)
	}
	cluster := "cluster:gcp://container.googleapis.com/projects/demo-project/locations/us-central1/clusters/prod"
	if got := g.edges(cluster, model.EdgeContains); got != nil {
		t.Errorf("no instance of the cluster was listed: %q", got)
	}
	// Nothing is read that was not asked for.
	if warned(g.Warnings, "") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

// Narrow scopes that still allow reaching the whole account make a conditional
// edge; scopes with nothing of use make none.
func TestMachineScopes(t *testing.T) {
	instance := func(scopes ...string) string {
		return scoped_("zones/us-central1-a", "instances", `{"name":"vm","zone":"`+self+`/zones/us-central1-a","status":"RUNNING","serviceAccounts":[{"email":"`+defaultAccount+`","scopes":["https://www.googleapis.com/auth/`+strings.Join(scopes, `","https://www.googleapis.com/auth/`)+`"]}]}`)
	}
	vm := machineNode + "vm"
	full := saNode + defaultAccount
	for name, test := range map[string]struct {
		scopes []string
		want   []string
	}{
		"nothing of use": {[]string{"logging.write", "monitoring.write"}, nil},
		"everything":     {[]string{"cloud-platform"}, []string{full}},
		"storage":        {[]string{"devstorage.read_only"}, []string{full + "#scopes=devstorage.read_only"}},
		// Editor may start a machine that runs as itself without the limits.
		"compute": {[]string{"compute"}, []string{full + "#scopes=compute", full + "?"}},
	} {
		f := NewFake(t)
		f.Set("GET "+c+"/aggregated/instances", 200, instance(test.scopes...))
		g := scanFake(t, f)
		if got := g.edges(vm, model.EdgeRunsAs); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// Network firewall policies are not judged, so a closed port is not known.
func TestNetworkFirewallPolicy(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+c+"/global/firewallPolicies", 200, items(`{"name":"p","associations":[{"attachmentTarget":"`+self+`/global/networks/default"}]}`))
	g := scanFake(t, f)
	if !warned(g.Warnings, "firewall policies", "not judged") {
		t.Errorf("warnings %q", g.Warnings)
	}
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: true})
	for _, e := range g.Edges {
		if e.Type == model.EdgeExposes && e.To == machineNode+"web-1" && !model.Bool(e.Properties, model.PropConditional) {
			t.Error("the edge does not say that a policy may refuse it")
		}
	}
	f.Set("GET "+c+"/global/firewalls", 200, `{}`)
	scanFake(t, f).has(machineNode+"web-1", map[string]any{model.PropExposed: nil})
}

func TestNoRouteNoExposure(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+c+"/global/routes", 200, `{}`)
	scanFake(t, f).has(machineNode+"web-1", map[string]any{model.PropExposed: false})
}

// The instances of a network that another project holds are judged by that
// project's rules.
func TestSharedNetwork(t *testing.T) {
	const host = "https://www.googleapis.com/compute/v1/projects/host-project"
	f := NewFake(t)
	f.Set("GET "+c+"/aggregated/instances", 200, scoped_("zones/us-central1-a", "instances",
		`{"name":"vm","zone":"`+self+`/zones/us-central1-a","status":"RUNNING","networkInterfaces":[{"network":"`+host+`/global/networks/shared","accessConfigs":[{"natIP":"203.0.113.9"}]}]}`))
	base := "GET compute.googleapis.com/compute/v1/projects/host-project/global/"
	f.Set(base+"firewalls", 403, denied)
	f.Set(base+"routes", 403, denied)
	f.Set(base+"firewallPolicies", 403, denied)
	g := scanFake(t, f)
	g.has(machineNode+"vm", map[string]any{model.PropExposed: nil})
	if !warned(g.Warnings, "compute.firewalls.list", "host-project") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func TestPages(t *testing.T) {
	f := NewFake(t)
	// The fake answers every page the same, so the token repeats.
	f.Set("GET secretmanager.googleapis.com/v1/projects/demo-project/secrets", 200, `{"secrets":[],"nextPageToken":"again"}`)
	g := scanFake(t, f)
	if !warned(g.Warnings, "secretmanager.secrets.list", "same page") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

// Names from answers go into paths; one that could lead elsewhere is not asked.
func TestHostileNames(t *testing.T) {
	f := NewFake(t)
	f.Set("GET secretmanager.googleapis.com/v1/projects/demo-project/secrets", 200,
		`{"secrets":[{"name":"projects/x/secrets/a/versions/latest:access?"},{"name":"projects/../../v1/x"},{"name":"projects/x/secrets/db:access"}]}`)
	f.Set("GET run.googleapis.com/v1/projects/demo-project/locations", 200, `{"locations":[{"locationId":"evil.example.com/x"}]}`)
	f.Set("GET aiplatform.googleapis.com/v1/projects/demo-project/locations", 200, `{"locations":[{"locationId":"evil.example.com#"},{"locationId":"global"}]}`)
	g := scanFake(t, f)
	for _, r := range f.Seen() {
		if strings.Contains(r, ":access") || strings.Contains(r, "..") || strings.Contains(r, "example.com/x") || strings.Contains(r, "evil") || strings.Contains(r, "global-aiplatform") {
			t.Errorf("sent %s", r)
		}
	}
	if !warned(g.Warnings, "secretmanager.secrets.getIamPolicy") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func TestProjects(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+crmBase+"projects:search", 200, `{"projects":[{"projectId":"zeta-project"},{"projectId":"demo-project","displayName":"Demo"},{"projectId":"../x"}]}`)
	found, err := Projects(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].ID != "demo-project" || found[0].Label != "Demo" || found[1].ID != "zeta-project" {
		t.Errorf("%+v", found)
	}
}

func TestNewNeedsAProject(t *testing.T) {
	f := NewFake(t)
	o := f.Options(t)
	for _, id := range []string{"", "a/b", "x\"; drop", "UPPER-CASE"} {
		o.Project = id
		if _, err := New(context.Background(), o); err == nil {
			t.Errorf("%q was accepted", id)
		}
	}
	o.Project = ""
	o.Getenv = func(k string) string { return map[string]string{"GOOGLE_CLOUD_PROJECT": "demo-project"}[k] }
	col, err := New(context.Background(), o)
	if err != nil || col.Source().ID != "demo-project" || col.Credential() != "gcloud auth print-access-token" {
		t.Fatalf("%v", err)
	}
	// A project that does not exist is no scan; one that may not be read is.
	o.Getenv = func(string) string { return "" }
	o.Project = "missing-project"
	if _, err := New(context.Background(), o); err == nil {
		t.Error("a project that is not there")
	}
	f.Set("GET "+crmBase+"projects/demo-project", 403, denied)
	o.Project = "demo-project"
	col, err = New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := col.Scan(context.Background())
	if err != nil || !warned(scan.Warnings, "above the project") {
		t.Errorf("%v %q", err, scan.Warnings)
	}
}

func TestEvents(t *testing.T) {
	f := NewFake(t)
	f.Set("POST logging.googleapis.com/v2/entries:list", 200, `{"entries":[
		{"timestamp":"2026-12-30T10:00:00Z","insertId":"a1","resource":{"labels":{"location":"global"}},
		 "protoPayload":{"serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey","resourceName":"projects/-/serviceAccounts/1",
		 "authenticationInfo":{"principalEmail":"`+webAccount+`"},"requestMetadata":{"callerIp":"203.0.113.50","callerSuppliedUserAgent":"curl/8"},
		 "request":{"password":"`+fakePassword+`"}}},
		{"timestamp":"2026-12-30T10:01:00Z","insertId":"a2","protoPayload":{"serviceName":"storage.googleapis.com","methodName":"storage.setIamPermissions",
		 "authenticationInfo":{"principalEmail":"Owner@example.com"},"status":{"code":7}}}]}`)
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	events, warnings, err := col.Events(context.Background(), time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if err != nil || warnings != nil || len(events) != 2 {
		t.Fatalf("%d events, %q, %v", len(events), warnings, err)
	}
	a, b := events[0], events[1]
	if a.Action != "iam.googleapis.com:google.iam.admin.v1.CreateServiceAccountKey" || a.Actor != saNode+webAccount ||
		a.ActorKind != "service_account" || a.SourceAddress != "203.0.113.50" || a.Region != "global" || !*a.Succeeded ||
		a.Target != "//iam.googleapis.com/projects/-/serviceAccounts/1" || a.ID != "a1" || a.Account != "demo-project" || a.Provider != "gcp" {
		t.Errorf("%+v", a)
	}
	if b.Actor != "identity:gcp:user:owner@example.com" || *b.Succeeded {
		t.Errorf("%+v", b)
	}
	if strings.Contains(fmt.Sprintf("%+v", events), fakePassword) {
		t.Error("an event holds the request body")
	}

	// A denied log is an error; a later page that fails is a warning.
	f.Set("POST logging.googleapis.com/v2/entries:list", 403, denied)
	if _, _, err := col.Events(context.Background(), time.Now()); err == nil {
		t.Error("denied, and no error")
	}
	f.Set("POST logging.googleapis.com/v2/entries:list", 200, `{"nextPageToken":"again"}`)
	if _, warnings, err := col.Events(context.Background(), time.Now()); err != nil || !warned(warnings, "same page") {
		t.Errorf("%q %v", warnings, err)
	}
	f.Set("POST logging.googleapis.com/v2/entries:list", 403, disabled("projects/111122223333"))
	if events, _, err := col.Events(context.Background(), time.Now()); err == nil || events != nil {
		t.Errorf("a log that is off: %v", err)
	}
}

func TestSampleDataIsAskedFor(t *testing.T) {
	f := NewFake(t)
	scanFake(t, f)
	if f.saw("/o") && f.saw("/storage/v1/b/demo-private-data/o") {
		t.Error("objects were listed without --sample-data")
	}
	o := f.Options(t)
	o.SampleData = true
	f.Set("GET storage.googleapis.com/storage/v1/b/demo-public-site/o/index.html", 403, denied)
	col, err := New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := col.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	g := graphOf{t, scan}
	g.has(bucketNode+"demo-public-site", map[string]any{model.PropDataScan: "failed"})
	g.has(bucketNode+"demo-private-data", map[string]any{model.PropDataScan: "ok"})
	if !warned(g.Warnings, "storage.objects.get", "denied") {
		t.Errorf("warnings %q", g.Warnings)
	}
}

func TestLongOperationIsOneEvent(t *testing.T) {
	entry := func(id, operation, extra string) string {
		return `{"timestamp":"2026-12-30T10:00:00Z","insertId":"` + id + `",` + operation + `
			"protoPayload":{"serviceName":"compute.googleapis.com","methodName":"v1.compute.firewalls.insert"` + extra + `}}`
	}
	f := NewFake(t)
	f.Set("POST logging.googleapis.com/v2/entries:list", 200, `{"entries":[`+strings.Join([]string{
		entry("start", `"operation":{"id":"op-1","producer":"compute.googleapis.com","first":true},`, ""),
		entry("end", `"operation":{"id":"op-1","producer":"compute.googleapis.com","last":true},`, ""),
		entry("whole", `"operation":{"id":"op-2","first":true,"last":true},`, ""),
		entry("plain", "", ""),
		entry("refused", `"operation":{"id":"op-3","first":true},`, `,"status":{"code":7}`),
	}, ",")+`]}`)
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	events, _, err := col.Events(context.Background(), time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	if want := []string{"end", "whole", "plain", "refused"}; !slices.Equal(ids, want) {
		t.Errorf("events %q, want %q", ids, want)
	}
}

// Who is from outside is only said where it is known.
func TestExternalPrincipals(t *testing.T) {
	const policy = `{"bindings":[{"role":"roles/owner","members":["user:owner@example.com","user:someone@gmail.com","user:partner@partner.test",
		"serviceAccount:ci@other-project.iam.gserviceaccount.com","serviceAccount:999999999999-compute@developer.gserviceaccount.com"]}]}`
	key := "POST " + crmBase + "projects/demo-project:getIamPolicy"
	f := NewFake(t)
	f.Set(key, 200, policy)
	g := scanFake(t, f)
	g.has("identity:gcp:user:owner@example.com", map[string]any{model.PropExternal: false, model.PropConsoleAccess: true, model.PropMFA: nil})
	g.has("identity:gcp:user:someone@gmail.com", map[string]any{model.PropExternal: true})
	g.has("identity:gcp:user:partner@partner.test", map[string]any{model.PropExternal: nil})
	g.has(saNode+"ci@other-project.iam.gserviceaccount.com", map[string]any{model.PropExternal: true, model.PropStub: true})
	g.has(saNode+"999999999999-compute@developer.gserviceaccount.com", map[string]any{model.PropExternal: true})
	g.has(saNode+defaultAccount, map[string]any{model.PropExternal: false, model.PropConsoleAccess: false})

	// A project of one person has no organisation.
	f.Set("GET "+crmBase+"projects/demo-project", 200, `{"name":"projects/111122223333","projectId":"demo-project"}`)
	g = scanFake(t, f)
	g.has("identity:gcp:user:someone@gmail.com", map[string]any{model.PropExternal: nil, model.PropAdmin: true})
}

// Public access prevention stops what a policy would allow.
func TestPublicAccessPrevention(t *testing.T) {
	f := NewFake(t)
	f.Set("GET storage.googleapis.com/storage/v1/b/demo-private-data/iam", 200,
		`{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`)
	g := scanFake(t, f)
	g.has(bucketNode+"demo-private-data", map[string]any{model.PropPublic: false, model.PropExposed: false})
	if slices.ContainsFunc(g.Edges, func(e model.Edge) bool { return e.Type == model.EdgeExposes && e.To == bucketNode+"demo-private-data" }) {
		t.Error("a bucket that can not be public is exposed")
	}
}

// When there is more than one reading takes, the newest entries are read.
func TestEventsNewestFirst(t *testing.T) {
	old := maxEventPages
	maxEventPages = 1
	defer func() { maxEventPages = old }()
	const list = "POST logging.googleapis.com/v2/entries:list"
	f := NewFake(t)
	f.Set(list, 200, `{"entries":[{"timestamp":"2026-12-30T10:00:00Z","insertId":"new","protoPayload":{"serviceName":"a","methodName":"b"}}],"nextPageToken":"more"}`)
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	events, warnings, err := col.Events(context.Background(), time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if err != nil || len(events) != 1 || !warned(warnings, "gcp: ", "older") {
		t.Errorf("%d events, %q, %v", len(events), warnings, err)
	}
	if !strings.Contains(f.Body(list), `"orderBy":"timestamp desc"`) {
		t.Errorf("request %s", f.Body(list))
	}
}

func TestNodesOfGKEAreToldApart(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+c+"/aggregated/instances", 200, scoped_("zones/us-central1-a", "instances",
		`{"name":"gke-prod-pool-1","zone":"`+self+`/zones/us-central1-a","labels":{"goog-gke-node":""}},
		{"name":"gke-lookalike","zone":"`+self+`/zones/us-central1-a"},{"name":"vm","zone":"`+self+`/zones/us-central1-a","labels":{"goog-gke-node":""}}`))
	g := scanFake(t, f)
	g.has(machineNode+"gke-prod-pool-1", map[string]any{model.PropNativeType: "compute.googleapis.com/GKENode"})
	g.has(machineNode+"gke-lookalike", map[string]any{model.PropNativeType: nativeInstance})
	g.has(machineNode+"vm", map[string]any{model.PropNativeType: nativeInstance})
}
