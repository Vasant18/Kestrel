package azure_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/azure"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

func scanOf(t *testing.T, f *fake, change func(*azure.Options)) *model.Scan {
	t.Helper()
	o := f.options(t)
	if change != nil {
		change(&o)
	}
	c, err := azure.New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := c.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

func node(t *testing.T, s *model.Scan, typ model.NodeType, id string) map[string]any {
	t.Helper()
	want := model.ResourceID(typ, "azure", strings.ToLower(id))
	for _, n := range s.Nodes {
		if n.ID == want {
			return n.Properties
		}
	}
	t.Fatalf("no node %s", want)
	return nil
}

func nid(typ model.NodeType, id string) string {
	return model.ResourceID(typ, "azure", strings.ToLower(id))
}

func edge(s *model.Scan, from string, typ model.EdgeType, to string) (model.Edge, bool) {
	for _, e := range s.Edges {
		if e.From == from && e.Type == typ && e.To == to {
			return e, true
		}
	}
	return model.Edge{}, false
}

func TestScanOfASubscription(t *testing.T) {
	f := newFake(t)
	scan := scanOf(t, f, nil)
	if !scan.Complete {
		t.Fatalf("warnings: %q", scan.Warnings)
	}
	if scan.Source.ID != sub || scan.Source.Label != "example" {
		t.Errorf("source %+v", scan.Source)
	}
	for _, n := range scan.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s: %v", n.ID, err)
		}
		if n.Type != model.NodeImage && n.Type != model.NodeDataClass && n.Type != model.NodeSecret &&
			n.ID != model.InternetID && model.String(n.Properties, model.PropAccount) != sub {
			t.Errorf("%s has no account", n.ID)
		}
	}

	checks := []struct {
		typ  model.NodeType
		id   string
		prop string
		want any
	}{
		{model.NodeMachine, webVM, model.PropExposed, true},
		{model.NodeMachine, webVM, model.PropOpenPorts, []string{"tcp/22"}},
		{model.NodeMachine, webVM, model.PropRunning, true},
		{model.NodeMachine, webVM, model.PropAzurePasswordLogin, true},
		{model.NodeMachine, webVM, model.PropAzureSecureBoot, false},
		{model.NodeMachine, webVM, model.PropInstanceID, "azure:" + strings.ToLower(webVM)},
		{model.NodeMachine, webVM, model.PropPublicIP, "203.0.113.10"},
		{model.NodeMachine, backVM, model.PropExposed, true},
		{model.NodeMachine, backVM, model.PropOpenPorts, []string{"tcp/8080"}},
		{model.NodeMachine, backVM, model.PropPublicEndpoint, false},
		{model.NodeLoadBalancer, lbID, model.PropOpenPorts, []string{"tcp/80"}},
		{model.NodeFirewall, nsgNIC, model.PropOpenPorts, []string{"tcp/22"}},
		{model.NodeNetwork, vnet, model.PropFlowLogs, true},
		{model.NodeNetwork, vnet, model.PropAzureFlowLogDays, 30},
		{model.NodeBucket, private, model.PropPublic, false},
		{model.NodeBucket, private, model.PropAzureAnyNetwork, false},
		{model.NodeBucket, private, model.PropCustomerKey, true},
		{model.NodeBucket, public, model.PropPublic, true},
		{model.NodeBucket, public, model.PropPublicAccessBlock, false},
		{model.NodeBucket, public, model.PropLocalAuth, true},
		{model.NodeBucket, public, model.PropMinTLS, 1.0},
		{model.NodeBucket, public, model.PropTLSRequired, false},
		{model.NodeBucket, public + "/blobServices/default/containers/assets", model.PropPublic, true},
		{model.NodeBucket, public + "/blobServices/default/containers/logs", model.PropPublic, false},
		{model.NodeDatabase, sqlServer, model.PropExposed, true},
		{model.NodeDatabase, sqlServer, model.PropLogging, false},
		{model.NodeDatabase, sqlServer, model.PropAzureEntraAdmin, false},
		{model.NodeDatabase, sqlServer + "/databases/orders", model.PropEncrypted, false},
		{model.NodeDatabase, pg, model.PropExposed, false},
		{model.NodeDatabase, pg, model.PropAzureEntraOnly, true},
		{model.NodeDatabase, mysql, model.PropExposed, false},
		{model.NodeDatabase, mysql, model.PropAzureServicesAllowed, true},
		{model.NodeDatabase, mysql, model.PropTLSRequired, false},
		{model.NodeDatabase, mysql, model.PropMinTLS, 1.0},
		{model.NodeSecretStore, vault, model.PropDeletionProtection, false},
		{model.NodeSecretStore, vault, model.PropAzureSoftDelete, true},
		{model.NodeSecretStore, vault, model.PropLogging, false},
		{model.NodeFunction, site, model.PropExposed, true},
		{model.NodeFunction, site, model.PropMinTLS, 1.0},
		{model.NodeFunction, site, model.PropAzurePlainFTP, true},
		{model.NodeWorkload, rg("Microsoft.App/containerApps/web"), model.PropExposed, true},
		{model.NodeWorkload, rg("Microsoft.ContainerInstance/containerGroups/job"), model.PropOpenPorts, []string{"tcp/9000"}},
		{model.NodeCluster, rg("Microsoft.ContainerService/managedClusters/aks"), model.PropExposed, true},
		{model.NodeCluster, rg("Microsoft.ContainerService/managedClusters/aks"), model.PropEndpoint, "aks-abc.hcp.westeurope.azmk8s.io"},
		{model.NodeRegistry, rg("Microsoft.ContainerRegistry/registries/reg"), model.PropPublic, true},
		{model.NodeAIService, rg("Microsoft.CognitiveServices/accounts/llm"), model.PropAzureAnyNetwork, true},
		{model.NodeAIService, rg("Microsoft.MachineLearningServices/workspaces/ml"), model.PropAzureAnyNetwork, false},
		{model.NodeAccount, subPath, model.PropAzureOwners, 2},
		{model.NodeAccount, subPath, model.PropAzureWorkloadOwners, 1},
		{model.NodeAccount, subPath, model.PropLogging, false},
		{model.NodeAccount, subPath, model.PropAzureDefenderOff, []string{"VirtualMachines"}},
		{model.NodeIdentity, webID, model.PropSignInName, webClient},
		{model.NodeIdentity, webID, model.PropAdmin, false},
		{model.NodeIdentity, webID, model.PropFederatedSubjects, []string{"token.actions.githubusercontent.com repo:example/app:pull_request"}},
		{model.NodeIdentity, ownerUser, model.PropAdmin, true},
		{model.NodeIdentity, ownerUser, model.PropStub, true},
		{model.NodeIdentity, pipeline, model.PropAdmin, true},
		{model.NodeIdentity, poolID, model.PropAdmin, false},
	}
	for _, c := range checks {
		got := node(t, scan, c.typ, c.id)[c.prop]
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(c.want)
		if string(a) != string(b) {
			t.Errorf("%s %s: %s, want %s", c.id[strings.LastIndexByte(c.id, '/')+1:], c.prop, a, b)
		}
	}

	internet := model.InternetID
	account := nid(model.NodeAccount, subPath)
	web, records := nid(model.NodeIdentity, webID), nid(model.NodeBucket, private+"/blobServices/default/containers/records")
	edges := []struct {
		from string
		typ  model.EdgeType
		to   string
		want bool
	}{
		{internet, model.EdgeExposes, nid(model.NodeMachine, webVM), true},
		{internet, model.EdgeExposes, nid(model.NodeMachine, backVM), false}, // only through the balancer
		{internet, model.EdgeExposes, nid(model.NodeLoadBalancer, lbID), true},
		{nid(model.NodeLoadBalancer, lbID), model.EdgeRoutesTo, nid(model.NodeMachine, backVM), true},
		{nid(model.NodeMachine, webVM), model.EdgeRunsAs, web, true},
		{web, model.EdgeCanRead, nid(model.NodeBucket, private), true},
		{web, model.EdgeCanRead, records, true},
		{web, model.EdgeCanWrite, records, false},
		{web, model.EdgeCanRead, nid(model.NodeBucket, public), false},
		{web, model.EdgeCanRead, nid(model.NodeSecretStore, vault), true},
		{nid(model.NodeIdentity, ownerUser), model.EdgeControls, account, true},
		{nid(model.NodeIdentity, poolID), model.EdgeControls, account, false},
		{nid(model.NodeIdentity, poolID), model.EdgeCanRead, records, false},
		// The group may run commands on the machines, and so become them.
		{nid(model.NodeIdentity, operators), model.EdgeCanAssume, web, true},
		{nid(model.NodeIdentity, operators), model.EdgeCanAssume, nid(model.NodeIdentity, poolID), false},
		// An owner reads the account that takes no key through its actions? No: data needs a data action.
		{nid(model.NodeIdentity, ownerUser), model.EdgeCanRead, records, false},
		{nid(model.NodeIdentity, ownerUser), model.EdgeCanRead, nid(model.NodeBucket, public), true},
		{account, model.EdgeContains, nid(model.NodeMachine, webVM), true},
		{account, model.EdgeContains, records, false},
	}
	for _, c := range edges {
		if _, got := edge(scan, c.from, c.typ, c.to); got != c.want {
			t.Errorf("%s -%s-> %s: %v, want %v", c.from, c.typ, c.to, got, c.want)
		}
	}

	// Nothing that was read as a value of a variable is kept.
	out, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{envSecret, clientSecret, token} {
		if strings.Contains(string(out), secret) {
			t.Error("a secret is in the scan")
		}
	}
	secrets := 0
	for _, n := range scan.Nodes {
		if n.Type == model.NodeSecret {
			secrets++
		}
	}
	if secrets != 2 {
		t.Errorf("%d secret variables, want 2", secrets)
	}
	for _, r := range f.requests() {
		if !strings.HasPrefix(r, "GET ") && !strings.Contains(r, "/oauth2/v2.0/token") {
			t.Errorf("not a read: %s", r)
		}
		if strings.Contains(r, ".blob.") {
			t.Errorf("blobs were read without --sample-data: %s", r)
		}
	}
}

const paths = `
path_rules:
  - id: T-PUBLIC
    severity: CRITICAL
    title: "container open to anyone"
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES], node: [BUCKET], where: [{property: public, is: true}]}
    fix: "x"
  - id: T-ROLE
    severity: CRITICAL
    title: "exposed machine reads a private store"
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES, ROUTES_TO], node: [MACHINE], hops: 2}
      - {edge: [RUNS_AS, CAN_ASSUME], node: [IDENTITY]}
      - {edge: [CAN_READ], node: [BUCKET], where: [{property: public, is: false}]}
    fix: "x"
`

func TestTheTwoFindingsEndToEnd(t *testing.T) {
	scan := scanOf(t, newFake(t), nil)
	set, err := rules.Parse([]byte(paths))
	if err != nil {
		t.Fatal(err)
	}
	_, e := graph.Judge([]model.Scan{*scan}, set, scan.TakenAt)
	got := map[string][]string{}
	for _, f := range e.Findings {
		got[f.RuleID] = append(got[f.RuleID], f.Path[len(f.Path)-1])
	}
	open := []string{
		nid(model.NodeBucket, public),
		nid(model.NodeBucket, public+"/blobServices/default/containers/assets"),
	}
	slices.Sort(got["T-PUBLIC"])
	if !slices.Equal(got["T-PUBLIC"], open) {
		t.Errorf("public: %q", got["T-PUBLIC"])
	}
	if len(got["T-ROLE"]) != 1 || !strings.Contains(got["T-ROLE"][0], "/storageaccounts/privatedata") {
		t.Errorf("role: %q", got["T-ROLE"])
	}
	// The images were not scanned for vulnerabilities here; nothing else is left out.
	for _, w := range e.Warnings {
		if !strings.HasPrefix(w, "vulnerability scan not run") {
			t.Errorf("warning: %q", w)
		}
	}
}

func TestSampleData(t *testing.T) {
	f := newFake(t)
	scan := scanOf(t, f, func(o *azure.Options) { o.SampleData = true })
	if !scan.Complete {
		t.Fatalf("warnings: %q", scan.Warnings)
	}
	for _, id := range []string{private, private + "/blobServices/default/containers/records"} {
		if got := node(t, scan, model.NodeBucket, id)[model.PropDataScan]; got != "ok" {
			t.Errorf("%s: data_scan %v", id, got)
		}
		e, ok := edge(scan, nid(model.NodeBucket, id), model.EdgeHoldsData, model.DataClassNodeID("payment-card"))
		if n, _ := e.Properties[model.PropCount].(int); !ok || n < 3 {
			t.Errorf("%s: holds %v", id, e.Properties)
		}
	}
	out, _ := json.Marshal(scan)
	if strings.Contains(string(out), "4111"+"111111111111") {
		t.Error("a sample is in the scan")
	}
}

func TestSampleThatCanNotBeRead(t *testing.T) {
	// Neither a blob that can not be read nor a list of blobs that can not be.
	for _, gone := range []string{"/records/cards.csv", "/records?list"} {
		f := newFake(t)
		delete(f.blobs, "privatedata.blob.core.windows.net"+gone)
		scan := scanOf(t, f, func(o *azure.Options) { o.SampleData = true })
		if scan.Complete {
			t.Errorf("%s: complete", gone)
		}
		for _, id := range []string{private, private + "/blobServices/default/containers/records"} {
			if got := node(t, scan, model.NodeBucket, id)[model.PropDataScan]; got != "failed" {
				t.Errorf("%s: %s: data_scan %v", gone, id, got)
			}
		}
	}
}

// A balancer only leads to a machine whose groups let the forwarded port in.
func TestBalancerToAClosedPort(t *testing.T) {
	f := newFake(t)
	key := strings.ToLower(subPath + "/providers/Microsoft.Network/loadBalancers")
	f.answers[key] = strings.Replace(f.answers[key], `"backendPort":8080`, `"backendPort":9999`, 1)
	scan := scanOf(t, f, nil)
	if got := node(t, scan, model.NodeMachine, backVM)[model.PropExposed]; got != false {
		t.Errorf("machine: %v", got)
	}
	if got := node(t, scan, model.NodeLoadBalancer, lbID)[model.PropExposed]; got != false {
		t.Errorf("balancer: %v", got)
	}
	if _, ok := edge(scan, nid(model.NodeLoadBalancer, lbID), model.EdgeRoutesTo, nid(model.NodeMachine, backVM)); ok {
		t.Error("routes to a machine that refuses the port")
	}
}

// Behind an application gateway a machine is reached through it only.
func TestApplicationGateway(t *testing.T) {
	f := newFake(t)
	id := rg("Microsoft.Network/applicationGateways/gw")
	f.answers[strings.ToLower(subPath+"/providers/Microsoft.Network/applicationGateways")] = values(res(id, "",
		`"frontendIPConfigurations":[{"id":"f","properties":{"publicIPAddress":{"id":"p"}}}],"frontendPorts":[{"id":"p443","properties":{"port":443}}],`+
			`"httpListeners":[{"id":"l","properties":{"frontendIPConfiguration":{"id":"f"},"frontendPort":{"id":"p443"}}}],`+
			`"backendAddressPools":[{"id":"b","properties":{"backendAddresses":[{"fqdn":"api.example.com"},{"ipAddress":"10.0.0.5"}]}},`+
			`{"id":"unused","properties":{"backendAddresses":[{"ipAddress":"10.0.0.4"}]}}],`+
			`"requestRoutingRules":[{"properties":{"httpListener":{"id":"l"},"backendAddressPool":{"id":"b"}}}]`))
	scan := scanOf(t, f, nil)
	gw := nid(model.NodeLoadBalancer, id)
	for to, want := range map[string]bool{nid(model.NodeFunction, site): true, nid(model.NodeMachine, backVM): true, nid(model.NodeMachine, webVM): false} {
		if _, ok := edge(scan, gw, model.EdgeRoutesTo, to); ok != want {
			t.Errorf("%s: %v", to, ok)
		}
	}
	if _, ok := edge(scan, model.InternetID, model.EdgeExposes, gw); !ok {
		t.Error("the gateway is not exposed")
	}
}

// What was denied is not known, and is said once.
func TestDenied(t *testing.T) {
	f := newFake(t)
	p := strings.ToLower(subPath + "/providers/")
	for _, path := range []string{
		p + "microsoft.authorization/roleassignments",
		p + "microsoft.network/networksecuritygroups",
		strings.ToLower(private + "/blobServices/default/containers"),
		strings.ToLower(sqlServer + "/firewallRules"),
		strings.ToLower(site + "/config/web"),
		p + "microsoft.insights/diagnosticsettings",
	} {
		f.status[path] = 403
	}
	scan := scanOf(t, f, nil)
	if scan.Complete {
		t.Fatal("complete")
	}
	all := strings.Join(scan.Warnings, "\n")
	for _, want := range []string{"roleAssignments/read was denied", "networkSecurityGroups/read was denied",
		"containers/read was denied for privatedata", "firewallRules/read was denied", "sites/config/read was denied", "diagnosticSettings/read was denied"} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning %q in %q", want, scan.Warnings)
		}
	}
	absent := []struct {
		typ  model.NodeType
		id   string
		prop string
	}{
		{model.NodeAccount, subPath, model.PropAzureOwners},
		{model.NodeAccount, subPath, model.PropLogging},
		{model.NodeIdentity, webID, model.PropAdmin},
		{model.NodeMachine, webVM, model.PropExposed},
		{model.NodeMachine, webVM, model.PropOpenPorts},
		{model.NodeDatabase, sqlServer, model.PropExposed},
		{model.NodeFunction, site, model.PropExposed},
		{model.NodeFunction, site, model.PropMinTLS},
	}
	for _, a := range absent {
		if v, ok := node(t, scan, a.typ, a.id)[a.prop]; ok {
			t.Errorf("%s of %s is %v", a.prop, a.id, v)
		}
	}
}

// A service that a subscription never registered holds nothing.
func TestServiceNotRegistered(t *testing.T) {
	f := newFake(t)
	path := strings.ToLower(subPath + "/providers/Microsoft.Sql/servers")
	f.raw(path, 409, `{"error":{"code":"MissingSubscriptionRegistration","message":"not registered"}}`)
	scan := scanOf(t, f, nil)
	if !scan.Complete {
		t.Errorf("warnings: %q", scan.Warnings)
	}
}
