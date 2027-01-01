package azure_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/azure"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// findings judges a scan with the built-in rules: the names of the resources
// each rule found.
func findings(t *testing.T, scan *model.Scan) map[string]map[string]bool {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	_, e := graph.Judge([]model.Scan{*scan}, set, scan.TakenAt)
	out := map[string]map[string]bool{}
	for _, f := range e.Findings {
		if out[f.RuleID] == nil {
			out[f.RuleID] = map[string]bool{}
		}
		out[f.RuleID][f.Resource[strings.LastIndexByte(f.Resource, '/')+1:]] = true
	}
	return out
}

// Azure answers with this for a version or a region it does not have, which says
// nothing about what the subscription holds.
func TestUnknownVersionIsAWarning(t *testing.T) {
	f := newFake(t)
	f.raw(under("Microsoft.ContainerService/managedClusters"), 400,
		`{"error":{"code":"NoRegisteredProviderFound","message":"No registered resource provider found for location and API version"}}`)
	if scan := scanOf(t, f, nil); scan.Complete {
		t.Error("clusters were not read, and the scan is complete")
	}
}

func TestNextPageWithThePortWritten(t *testing.T) {
	f := newFake(t)
	f.answers[under("Microsoft.Compute/snapshots")] = `{"value":[],"nextLink":"https://management.azure.com:443` + subPath + `/providers/Microsoft.Compute/snapshots?page=2"}`
	scanOf(t, f, nil)
	n := 0
	for _, r := range f.requests() {
		if strings.HasSuffix(r, "/Microsoft.Compute/snapshots") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d pages", n)
	}
}

func TestActivityEntries(t *testing.T) {
	f := newFake(t)
	entry := func(id, extra string) string {
		return `{"eventDataId":"` + id + `","eventTimestamp":"` + time.Now().UTC().Format(time.RFC3339) +
			`","operationName":{"value":"Microsoft.Network/networkSecurityGroups/write"},"status":{"value":"Succeeded"}` + extra + `}`
	}
	f.answers[under("Microsoft.Insights/eventtypes/management/values")] = values(
		entry("1", ""), entry("", `,"category":{"value":"Administrative"}`))
	c, err := azure.New(context.Background(), f.options(t))
	if err != nil {
		t.Fatal(err)
	}
	events, warnings, err := c.Events(context.Background(), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != "1" {
		t.Errorf("an entry without a category: %+v", events)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "1 ") {
		t.Errorf("an entry that can not be used is not counted: %q", warnings)
	}
	for _, q := range f.queries() {
		if strings.Contains(q, "select") {
			t.Errorf("the properties are chosen: %s", q)
		}
	}
}

func TestMessageNamespaces(t *testing.T) {
	f := newFake(t)
	f.answers[under("Microsoft.ServiceBus/namespaces")] = values(res(rg("Microsoft.ServiceBus/namespaces/bus"), "", `"disableLocalAuth":false`))
	p := node(t, scanOf(t, f, nil), model.NodeQueue, rg("Microsoft.ServiceBus/namespaces/bus"))
	for _, name := range []string{model.PropPublicEndpoint, model.PropMinTLS} {
		if v, ok := p[name]; ok {
			t.Errorf("%s was not answered and is %v", name, v)
		}
	}
	for _, q := range f.queries() {
		if strings.Contains(q, "Microsoft.ServiceBus") || strings.Contains(q, "Microsoft.EventHub") {
			if !strings.Contains(q, "api-version=2024-01-01") {
				t.Errorf("asked %s", q)
			}
		}
	}
}

// Entra sign-in being on does not say that an administrator was set.
func TestPostgreSQLAdministrators(t *testing.T) {
	for list, want := range map[string]bool{values(): false, values(`{"properties":{"principalType":"User"}}`): true} {
		f := newFake(t)
		f.answers[strings.ToLower(pg+"/administrators")] = list
		if got := node(t, scanOf(t, f, nil), model.NodeDatabase, pg)[model.PropAzureEntraAdmin]; got != want {
			t.Errorf("%s: %v", list, got)
		}
	}
	f := newFake(t)
	f.status[strings.ToLower(pg+"/administrators")] = 403
	scan := scanOf(t, f, nil)
	if v, ok := node(t, scan, model.NodeDatabase, pg)[model.PropAzureEntraAdmin]; ok || scan.Complete {
		t.Errorf("denied: %v, complete %v", v, scan.Complete)
	}
	if !strings.Contains(azure.Role(), "flexibleServers/administrators/read") {
		t.Error("the role lacks the read of administrators")
	}
}

// An address rule may open a firewall that denies by default.
func TestAddressRules(t *testing.T) {
	for _, ranges := range [][]string{{"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"203.0.113.0/24"}} {
		want := len(ranges) == 2 || ranges[0] == "0.0.0.0/0"
		var entries []string
		for _, r := range ranges {
			entries = append(entries, `{"value":"`+r+`","action":"Allow"}`)
		}
		acls := `{"defaultAction":"Deny","ipRules":[` + strings.Join(entries, ",") + `]}`
		f := newFake(t)
		f.alter(t, vault, `"publicNetworkAccess":"Enabled",`, `"publicNetworkAccess":"Enabled","networkAcls":`+acls+`,`)
		f.alter(t, under("Microsoft.ContainerRegistry/registries"), `"publicNetworkAccess":"Enabled"`, `"publicNetworkAccess":"Enabled","networkRuleSet":`+acls)
		f.alter(t, under("Microsoft.CognitiveServices/accounts"), `"publicNetworkAccess":"Enabled",`, `"publicNetworkAccess":"Enabled","networkAcls":`+acls+`,`)
		scan := scanOf(t, f, nil)
		registry := node(t, scan, model.NodeRegistry, rg("Microsoft.ContainerRegistry/registries/reg"))
		for name, got := range map[string]any{
			"vault":    node(t, scan, model.NodeSecretStore, vault)[model.PropAzureAnyNetwork],
			"registry": registry[model.PropAzureAnyNetwork],
			"pull":     registry[model.PropPublic],
			"AI":       node(t, scan, model.NodeAIService, rg("Microsoft.CognitiveServices/accounts/llm"))[model.PropAzureAnyNetwork],
		} {
			if got != want {
				t.Errorf("%q: %s is %v", ranges, name, got)
			}
		}
	}
}

// A premium file share account has no blob service to ask.
func TestFileStorage(t *testing.T) {
	f := newFake(t)
	files := rg("Microsoft.Storage/storageAccounts/shares")
	f.more(t, under("Microsoft.Storage/storageAccounts"), res(files, `"kind":"FileStorage"`,
		`"supportsHttpsTrafficOnly":true,"minimumTlsVersion":"TLS1_2","publicNetworkAccess":"Disabled","allowSharedKeyAccess":false`))
	for _, path := range []string{"/blobServices/default", "/blobServices/default/containers"} {
		f.raw(strings.ToLower(files+path), 400, `{"error":{"code":"FeatureNotSupportedForAccount","message":"Blob is not supported for the account."}}`)
	}
	scan := scanOf(t, f, func(o *azure.Options) { o.SampleData = true })
	if !scan.Complete {
		t.Errorf("warnings: %q", scan.Warnings)
	}
	set, _ := rules.Builtin()
	_, e := graph.Judge([]model.Scan{*scan}, set, scan.TakenAt)
	for _, w := range e.Warnings {
		if strings.Contains(w, "shares") {
			t.Errorf("warning: %s", w)
		}
	}
	found := findings(t, scan)
	for id, names := range found {
		if strings.HasPrefix(id, "AZURE-") && names["shares"] {
			t.Errorf("%s reports the file share account", id)
		}
	}
	for _, r := range f.requests() {
		if strings.Contains(r, "storageAccounts/shares/blobServices") {
			t.Errorf("asked %s", r)
		}
	}
}

// A finding fails only the control it is about, and a pass speaks only for the
// kind of resource the control is about.
func TestControls(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	judge := func(typ model.NodeType, p props) (failed, passed []string) {
		for i := range set.Posture {
			r := &set.Posture[i]
			if r.Provider != "azure" || r.Resource != typ {
				continue
			}
			switch v, _ := graph.JudgePosture(r, model.Node{ID: "x", Type: typ, Properties: p}, time.Now()); v {
			case graph.Fails:
				failed = append(failed, r.Controls["cis-azure-3.0.0"]...)
			case graph.Passes:
				passed = append(passed, r.Controls["cis-azure-3.0.0"]...)
			}
		}
		slices.Sort(failed)
		return slices.Compact(failed), passed
	}
	open := func(ports ...string) props { return props{"open_ports": ports, "azure_password_login": false} }
	db := func(native string, name string, v any) props { return props{"native_type": native, name: v} }
	const mysqlType = "Microsoft.DBforMySQL/flexibleServers"
	store := func(any bool) props {
		return props{"native_type": account, "engine": "storagev2", "public_endpoint": true, "azure_any_network": any}
	}
	for _, c := range []struct {
		name string
		typ  model.NodeType
		p    props
		want []string
		not  string // no control that begins with this is passed either
	}{
		{"a group that opens PostgreSQL", model.NodeFirewall, open("tcp/5432"), nil, ""},
		{"a group that opens SSH", model.NodeFirewall, open("tcp/22"), []string{"7.2"}, ""},
		{"a group that opens RDP", model.NodeFirewall, open("tcp/3389"), []string{"7.1"}, ""},
		{"a machine with SSH open", model.NodeMachine, open("tcp/22"), []string{"7.2"}, ""},
		{"a machine with RDP open", model.NodeMachine, open("tcp/3389"), []string{"7.1"}, ""},
		{"a machine with everything open", model.NodeMachine, open("all"), []string{"7.1", "7.2"}, ""},
		{"a machine with TCP open", model.NodeMachine, open("tcp/0-65535"), []string{"7.1", "7.2"}, "7.3"},
		{"an attached disk", model.NodeDisk, props{"customer_key": false, "status": "attached"}, []string{"8.3"}, "8.4"},
		{"a disk of a stopped machine", model.NodeDisk, props{"customer_key": false, "status": "reserved"}, []string{"8.3"}, "8.4"},
		{"an unattached disk", model.NodeDisk, props{"customer_key": false, "status": "unattached"}, []string{"8.4"}, "8.3"},
		{"an open SQL server", model.NodeDatabase, db(sqlType, "internet_exposed", true), []string{"5.1.2"}, ""},
		{"an open MySQL server", model.NodeDatabase, db(mysqlType, "internet_exposed", true), nil, "5.1"},
		{"an open Cosmos account", model.NodeDatabase, db(cosmosType, "azure_any_network", true), []string{"5.4.1"}, "5.1"},
		{"SQL without an administrator", model.NodeDatabase, db(sqlType, "azure_entra_admin", false), []string{"5.1.4"}, ""},
		{"PostgreSQL without one", model.NodeDatabase, db(pgType, "azure_entra_admin", false), nil, "5.1"},
		{"PostgreSQL open to Azure", model.NodeDatabase, db(pgType, "azure_services_allowed", true), []string{"5.2.5"}, "5.1"},
		{"SQL open to Azure", model.NodeDatabase, db(sqlType, "azure_services_allowed", true), nil, "5.2"},
		{"an encrypted PostgreSQL server", model.NodeDatabase, db(pgType, "encrypted", true), nil, "5.1"},
		{"an unencrypted SQL database", model.NodeDatabase, db(sqlDB, "encrypted", false), []string{"5.1.5"}, ""},
		{"PostgreSQL without TLS", model.NodeDatabase, db(pgType, "tls_required", false), []string{"5.2.1"}, "5.3"},
		{"MySQL without TLS", model.NodeDatabase, db(mysqlType, "tls_required", false), []string{"5.3.1"}, "5.2"},
		{"MySQL with old TLS", model.NodeDatabase, db(mysqlType, "min_tls", 1.0), []string{"5.3.2"}, ""},
		{"SQL with old TLS", model.NodeDatabase, db(sqlType, "min_tls", 1.0), nil, "5.3"},
		{"storage open to any network", model.NodeBucket, store(true), []string{"4.6", "4.7"}, ""},
		{"storage with a public endpoint and a firewall", model.NodeBucket, store(false), []string{"4.6"}, ""},
		{"a vault open to any network", model.NodeSecretStore, props{"azure_any_network": true}, nil, "3.3.7"},
	} {
		failed, passed := judge(c.typ, c.p)
		if !slices.Equal(failed, c.want) {
			t.Errorf("%s: fails %q, want %q", c.name, failed, c.want)
		}
		if c.not != "" && slices.ContainsFunc(passed, func(id string) bool { return strings.HasPrefix(id, c.not) }) {
			t.Errorf("%s: passes %q", c.name, passed)
		}
	}
}

// An escalation is a finding also when it is not known whether the identity is
// an administrator, and an administrator is reported as that alone.
func TestEscalationRules(t *testing.T) {
	set, _ := rules.Builtin()
	for name, c := range map[string]struct {
		p    props
		want []string
	}{
		"admin unknown":  {props{"escalates": true}, []string{"AZURE-IAM-005"}},
		"administrator":  {props{"admin": true, "escalates": false}, []string{"AZURE-IAM-004"}},
		"neither":        {props{"admin": false, "escalates": false}, nil},
		"can climb only": {props{"admin": false, "escalates": true}, []string{"AZURE-IAM-005"}},
	} {
		var got []string
		for i := range set.Posture {
			r := &set.Posture[i]
			if r.ID != "AZURE-IAM-004" && r.ID != "AZURE-IAM-005" {
				continue
			}
			if v, _ := graph.JudgePosture(r, model.Node{ID: "x", Type: r.Resource, Properties: c.p}, time.Now()); v == graph.Fails {
				got = append(got, r.ID)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
