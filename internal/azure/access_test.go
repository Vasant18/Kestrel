package azure_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// under is the answer key of a list of the subscription.
func under(provider string) string { return strings.ToLower(subPath + "/providers/" + provider) }

// alter changes one answer, and fails when what it looks for is not there.
func (f *fake) alter(t *testing.T, path, old, new string) {
	t.Helper()
	path = strings.ToLower(path)
	if !strings.Contains(f.answers[path], old) {
		t.Fatalf("no %q in the answer of %s", old, path)
	}
	f.answers[path] = strings.Replace(f.answers[path], old, new, 1)
}

// more adds entries to a list.
func (f *fake) more(t *testing.T, path string, entries ...string) {
	t.Helper()
	f.alter(t, path, `{"value":[`, `{"value":[`+strings.Join(entries, ",")+`,`)
}

const (
	accessAdmin = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
	clusterUser = "4abbcc35-e782-43d8-92c5-2d3f1bd2253f"
	deployer    = "bbbbbbbb-0000-0000-0000-000000000009"
)

func definitions() string { return under("Microsoft.Authorization/roleDefinitions") }
func assigned() string    { return under("Microsoft.Authorization/roleAssignments") }

// What is known of an administrator, of one who may be, and of one who may
// only hand out roles.
func TestIdentityFacts(t *testing.T) {
	f := newFake(t)
	f.more(t, definitions(), role(accessAdmin, "User Access Administrator", "BuiltInRole", `"*/read","Microsoft.Authorization/*"`, ""))
	f.more(t, assigned(), strings.Replace(assignment(webID, "ServicePrincipal", accessAdmin, subPath), `"scope"`, `"condition":"@Request[x]","scope"`, 1))
	scan := scanOf(t, f, nil)
	web := node(t, scan, model.NodeIdentity, webID)
	for _, p := range []string{model.PropAdmin, model.PropEscalates} {
		if v, ok := web[p]; ok && !(p == model.PropAdmin && v == false) {
			t.Errorf("conditional right: %s is %v", p, v)
		}
	}
	e, ok := edge(scan, nid(model.NodeIdentity, webID), model.EdgeControls, nid(model.NodeAccount, subPath))
	if !ok || e.Properties[model.PropConditional] != true {
		t.Errorf("no conditional edge: %v %v", ok, e.Properties)
	}
	for _, id := range []string{ownerUser, pipeline} {
		p := node(t, scan, model.NodeIdentity, id)
		if p[model.PropAdmin] != true || p[model.PropEscalates] != false {
			t.Errorf("administrator %s: admin %v escalates %v", id, p[model.PropAdmin], p[model.PropEscalates])
		}
	}

	// A managed identity that is Owner under a condition.
	f = newFake(t)
	f.more(t, assigned(), strings.Replace(assignment(webID, "ServicePrincipal", ownerRole, subPath), `"scope"`, `"condition":"@Request[x]","scope"`, 1))
	web = node(t, scanOf(t, f, nil), model.NodeIdentity, webID)
	if v, ok := web[model.PropAdmin]; ok {
		t.Errorf("admin is %v", v)
	}
	if v, ok := web[model.PropEscalates]; ok {
		t.Errorf("escalates is %v", v)
	}
}

// A condition on Owner limits what its holder may grant, not that they own.
func TestConditionalOwnersAreCounted(t *testing.T) {
	f := newFake(t)
	for _, a := range []string{assignment(webID, "ServicePrincipal", ownerRole, subPath), assignment(deployer, "User", ownerRole, subPath)} {
		f.more(t, assigned(), strings.Replace(a, `"scope"`, `"condition":"@Request[x]","scope"`, 1))
	}
	account := node(t, scanOf(t, f, nil), model.NodeAccount, subPath)
	for p, want := range map[string]int{model.PropAzureOwners: 4, model.PropAzureWorkloadOwners: 2} {
		if got, _ := model.Number(account, p); got != float64(want) {
			t.Errorf("%s is %v, want %d", p, account[p], want)
		}
	}
}

func TestClusterUserIsAdministratorWithoutEntra(t *testing.T) {
	for entra, want := range map[string]bool{"": true, `"aadProfile":{"managed":true},`: false} {
		f := newFake(t)
		f.more(t, definitions(), role(clusterUser, "Cluster User", "BuiltInRole", `"Microsoft.ContainerService/managedClusters/listClusterUserCredential/action"`, ""))
		f.more(t, assigned(), assignment(deployer, "User", clusterUser, subPath))
		f.alter(t, under("Microsoft.ContainerService/managedClusters"), `"enableRBAC":true,`, `"enableRBAC":true,`+entra)
		scan := scanOf(t, f, nil)
		_, got := edge(scan, nid(model.NodeIdentity, deployer), model.EdgeControls, nid(model.NodeCluster, rg("Microsoft.ContainerService/managedClusters/aks")))
		if got != want {
			t.Errorf("aadProfile %q: %v", entra, got)
		}
	}
}

// Deploying a container group again runs new code as its identity, and one that
// was given to it has to be named again.
func TestContainerGroupWriter(t *testing.T) {
	const writer = "cccccccc-0000-0000-0000-000000000002"
	for block, want := range map[string]bool{
		`"identity":{"type":"SystemAssigned","principalId":"` + apiID + `"},`:                                                                              true,
		`"identity":{"type":"UserAssigned","userAssignedIdentities":{"` + identity + `":{"principalId":"` + webID + `","clientId":"` + webClient + `"}}},`: false,
	} {
		f := newFake(t)
		f.more(t, definitions(), role(writer, "Writer", "CustomRole", `"Microsoft.ContainerInstance/containerGroups/write"`, ""))
		f.more(t, assigned(), assignment(deployer, "User", writer, subPath))
		f.alter(t, under("Microsoft.ContainerInstance/containerGroups"), `"location":"westeurope",`, `"location":"westeurope",`+block)
		scan := scanOf(t, f, nil)
		id := apiID
		if !want {
			id = webID
		}
		if _, got := edge(scan, nid(model.NodeIdentity, deployer), model.EdgeCanAssume, nid(model.NodeIdentity, id)); got != want {
			t.Errorf("%s: %v", block, got)
		}
	}
}

// SQL servers and databases are databases too, and listing Cosmos keys does not
// reach them.
func TestNoEdgeToEveryDatabaseThroughCosmos(t *testing.T) {
	const keys = "cccccccc-0000-0000-0000-000000000003"
	f := newFake(t)
	var accounts []string
	for i := range 201 {
		accounts = append(accounts, res(rg(fmt.Sprintf("Microsoft.DocumentDB/databaseAccounts/c%d", i)), "", `"publicNetworkAccess":"Disabled"`))
	}
	f.answers[under("Microsoft.DocumentDB/databaseAccounts")] = values(accounts...)
	f.more(t, definitions(), role(keys, "Keys", "CustomRole", `"Microsoft.DocumentDB/databaseAccounts/listKeys/action"`, ""))
	f.more(t, assigned(), assignment(deployer, "User", keys, subPath))
	scan := scanOf(t, f, nil)
	n := 0
	for _, e := range scan.Edges {
		if e.From == nid(model.NodeIdentity, deployer) && e.Type == model.EdgeCanRead {
			n++
			if e.Properties[model.PropAllOf] != nil {
				t.Fatalf("an edge to every database: %v", e.Properties)
			}
		}
	}
	if n != 201 {
		t.Errorf("%d edges", n)
	}
}
