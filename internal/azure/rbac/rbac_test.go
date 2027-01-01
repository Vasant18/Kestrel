package rbac

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	sub     = "s1"
	group   = "/subscriptions/s1/resourcegroups/g"
	account = group + "/providers/microsoft.storage/storageaccounts/a"
	vault   = group + "/providers/microsoft.keyvault/vaults/v"
	machine = group + "/providers/microsoft.compute/virtualmachines/m"
	mi      = group + "/providers/microsoft.managedidentity/userassignedidentities/i"
	cluster = group + "/providers/microsoft.containerservice/managedclusters/c"
	who     = "p1"
	other   = "p2"
)

func block(actions, notActions, dataActions, notDataActions string) []Permissions {
	f := strings.Fields
	return []Permissions{{f(actions), f(notActions), f(dataActions), f(notDataActions)}}
}

const blobs = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/"

var roles = map[string]Role{
	"owner":       {Name: "Owner", Permissions: block("*", "", "", "")},
	"contributor": {Name: "Contributor", Permissions: block("*", "Microsoft.Authorization/*/write Microsoft.Authorization/elevateAccess/Action", "", "")},
	"uaa":         {Name: "User Access Administrator", Permissions: block("*/read Microsoft.Authorization/*", "", "", "")},
	"reader":      {Name: "Reader", Permissions: block("*/read", "", "", "")},
	"blobreader":  {Name: "Blob reader", Permissions: block("", "", "microsoft.storage/storageaccounts/BLOBSERVICES/containers/blobs/read", "")},
	"allblobs":    {Name: "All but write", Permissions: block("", "", blobs+"*", blobs+"write")},
	"secrets":     {Name: "Secrets user", Permissions: block("", "", "Microsoft.KeyVault/vaults/secrets/getSecret/action", "")},
	"runner":      {Name: "Runner", Permissions: block("Microsoft.Compute/virtualMachines/runCommand/action", "", "", "")},
	"assigner":    {Name: "Assigner", Permissions: block("Microsoft.ManagedIdentity/userAssignedIdentities/assign/action", "", "", "")},
	"builder":     {Name: "Builder", Permissions: block("Microsoft.Compute/virtualMachines/write", "", "", "")},
	"federator":   {Name: "Federator", Permissions: block("Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write", "", "", "")},
	"k8sadmin":    {Name: "Cluster admin", Permissions: block("Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action", "", "", "")},
}

func yesPtr(v bool) *bool { return &v }

func resources() []Resource {
	return []Resource{
		{Node: "store", ID: account, Type: model.NodeBucket, Kind: StorageAccount, Keys: account},
		{Node: "container", ID: account + "/blobservices/default/containers/c", Type: model.NodeBucket, Kind: Container, Keys: account},
		{Node: "vault", ID: vault, Type: model.NodeSecretStore, Kind: Vault},
		{Node: "machine", ID: machine, Type: model.NodeMachine, Kind: Machine, Holds: []string{other}},
		{Node: NodeID(other), ID: mi, Type: model.NodeIdentity, Kind: ManagedIdentity, Principal: other},
		{Node: "cluster", ID: cluster, Type: model.NodeCluster, Kind: Cluster},
	}
}

func has(role, scope string) Assignment { return Assignment{Scope: scope, Role: role, Principal: who} }

// edges writes what came out as "READ store", with "?" for a conditional one.
func edges(r Result) []string {
	var out []string
	for _, e := range r.Edges {
		kind := strings.TrimPrefix(string(e.Type), "CAN_")
		to := e.To
		switch to {
		case NodeID(other):
			to = "identity"
		}
		s := kind + " " + to
		if model.Bool(e.Properties, model.PropConditional) {
			s += " ?"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func TestEvaluate(t *testing.T) {
	conditional := has("blobreader", "/subscriptions/s1")
	conditional.Condition = "@Resource[...]"
	denyBlobs := Deny{Name: "d", Scope: "/subscriptions/s1", Principals: []string{Everyone}, Permissions: block("", "", blobs+"read", "")}
	for _, c := range []struct {
		name             string
		assignments      []Assignment
		denies           []Deny
		change           func([]Resource)
		want             []string
		admin, escalates bool
	}{
		{name: "owner", assignments: []Assignment{has("owner", "/subscriptions/s1")}, admin: true, escalates: true,
			// Actions give the keys of a store, not its data; a vault by roles needs a data action.
			want: []string{"ASSUME identity", "CONTROLS account", "CONTROLS cluster", "READ container", "READ store", "WRITE container", "WRITE store"}},
		{name: "owner at a management group", assignments: []Assignment{has("owner", "/providers/microsoft.management/managementgroups/top")}, admin: true, escalates: true,
			want: []string{"ASSUME identity", "CONTROLS account", "CONTROLS cluster", "READ container", "READ store", "WRITE container", "WRITE store"}},
		{name: "owner of a resource group", assignments: []Assignment{has("owner", group)}, escalates: true,
			want: []string{"ASSUME identity", "CONTROLS cluster", "READ container", "READ store", "WRITE container", "WRITE store"}},
		{name: "owner of another group", assignments: []Assignment{has("owner", group+"2")}, escalates: true},
		{name: "contributor", assignments: []Assignment{has("contributor", "/subscriptions/s1")},
			want: []string{"ASSUME identity", "CONTROLS cluster", "READ container", "READ store", "WRITE container", "WRITE store"}},
		{name: "user access administrator", assignments: []Assignment{has("uaa", "/subscriptions/s1")}, escalates: true,
			want: []string{"CONTROLS account"}},
		{name: "reader", assignments: []Assignment{has("reader", "/subscriptions/s1")}},
		{name: "data reader, whatever the case", assignments: []Assignment{has("blobreader", account)}, want: []string{"READ container", "READ store"}},
		{name: "reader of one container", assignments: []Assignment{has("blobreader", account+"/blobservices/default/containers/c")}, want: []string{"READ container"}},
		{name: "not data actions", assignments: []Assignment{has("allblobs", account)}, want: []string{"READ container", "READ store"}},
		{name: "keys turned off", assignments: []Assignment{has("contributor", account)}, change: func(r []Resource) { r[0].LocalAuth, r[1].LocalAuth = yesPtr(false), yesPtr(false) }},
		{name: "a condition", assignments: []Assignment{conditional}, want: []string{"READ container ?", "READ store ?"}},
		{name: "a condition and one without", assignments: []Assignment{conditional, has("blobreader", account)}, want: []string{"READ container", "READ store"}},
		{name: "denied to everyone", assignments: []Assignment{has("blobreader", account)}, denies: []Deny{denyBlobs}},
		{name: "denied to another", assignments: []Assignment{has("blobreader", account)}, denies: []Deny{{Scope: "/subscriptions/s1", Principals: []string{other}, Permissions: denyBlobs.Permissions}},
			want: []string{"READ container", "READ store"}},
		{name: "excluded from the deny", assignments: []Assignment{has("blobreader", account)}, denies: []Deny{{Scope: "/subscriptions/s1", Principals: []string{Everyone}, Excluded: []string{who}, Permissions: denyBlobs.Permissions}},
			want: []string{"READ container", "READ store"}},
		{name: "a deny with exceptions that may include it", assignments: []Assignment{has("blobreader", account)}, denies: []Deny{{Scope: "/subscriptions/s1", Principals: []string{Everyone}, Excluded: []string{"some-group"}, Permissions: denyBlobs.Permissions}},
			want: []string{"READ container ?", "READ store ?"}},
		{name: "a deny of the scope alone", assignments: []Assignment{has("blobreader", account)}, denies: []Deny{{Scope: "/subscriptions/s1", ThisScopeOnly: true, Principals: []string{Everyone}, Permissions: denyBlobs.Permissions}},
			want: []string{"READ container", "READ store"}},
		{name: "secrets", assignments: []Assignment{has("secrets", vault)}, want: []string{"READ vault"}},
		{name: "vault by access policy", change: func(r []Resource) {
			r[2].ByPolicy, r[2].Policies = true, []AccessPolicy{{Principal: who, Secrets: []string{"Get"}}}
		}, want: []string{"READ vault"}},
		{name: "who may write the policy", assignments: []Assignment{has("contributor", vault)}, change: func(r []Resource) { r[2].ByPolicy = true },
			want: []string{"READ vault", "WRITE vault"}},
		{name: "who may write a vault governed by roles", assignments: []Assignment{has("contributor", vault)}},
		{name: "run command", assignments: []Assignment{has("runner", machine)}, want: []string{"ASSUME identity"}},
		{name: "attach with nowhere to put it", assignments: []Assignment{has("assigner", mi)}},
		{name: "attach", assignments: []Assignment{has("assigner", mi), has("builder", group)}, want: []string{"ASSUME identity"}},
		{name: "add a credential", assignments: []Assignment{has("federator", mi)}, want: []string{"ASSUME identity"}},
		{name: "cluster administrator", assignments: []Assignment{has("k8sadmin", cluster)}, want: []string{"CONTROLS cluster"}},
		{name: "cluster without local accounts", assignments: []Assignment{has("k8sadmin", cluster)}, change: func(r []Resource) { r[5].LocalAccounts = yesPtr(false) }},
	} {
		in := Input{Subscription: sub, Account: "account", Roles: roles, Assignments: c.assignments, Denies: c.denies, Resources: resources()}
		if c.change != nil {
			c.change(in.Resources)
		}
		got := Evaluate(in)
		slices.Sort(c.want)
		if !slices.Equal(edges(got), c.want) {
			t.Errorf("%s: %q, want %q", c.name, edges(got), c.want)
		}
		p := got.Principals[who]
		if p.Admin != c.admin || p.Escalates != c.escalates {
			t.Errorf("%s: admin %v escalates %v", c.name, p.Admin, p.Escalates)
		}
	}
}

func TestMissingRole(t *testing.T) {
	got := Evaluate(Input{Subscription: sub, Account: "account", Roles: roles, Resources: resources(),
		Assignments: []Assignment{has("gone", "/subscriptions/s1")}})
	if got.Principals[who].Complete || !slices.Equal(got.Missing, []string{"gone"}) {
		t.Errorf("%+v", got)
	}
}

// Very many stores that are all readable become one edge to the account.
func TestGathered(t *testing.T) {
	in := Input{Subscription: sub, Account: "account", Roles: roles, Assignments: []Assignment{has("blobreader", "/subscriptions/s1")}}
	for i := range maxEach + 1 {
		id := fmt.Sprintf("%s%d", account, i)
		in.Resources = append(in.Resources, Resource{Node: id, ID: id, Type: model.NodeBucket, Kind: StorageAccount, Keys: id})
	}
	got := Evaluate(in)
	if len(got.Edges) != 1 || got.Edges[0].To != "account" || got.Edges[0].Properties[model.PropAllOf] != "BUCKET" {
		t.Errorf("%d edges: %+v", len(got.Edges), got.Edges[0])
	}
	// Vaults next to them are a second edge to the same account.
	two := in
	two.Assignments = append(slices.Clone(in.Assignments), has("secrets", "/subscriptions/s1"))
	two.Resources = slices.Clone(in.Resources)
	for i := range maxEach + 1 {
		id := fmt.Sprintf("%s%d", vault, i)
		two.Resources = append(two.Resources, Resource{Node: id, ID: id, Type: model.NodeSecretStore, Kind: Vault})
	}
	types := map[any]bool{}
	got = Evaluate(two)
	for _, e := range got.Edges {
		types[e.Properties[model.PropAllOf]] = e.To == "account"
	}
	if len(got.Edges) != 2 || !types["BUCKET"] || !types["SECRET_STORE"] {
		t.Errorf("%d edges, %v", len(got.Edges), types)
	}
	// One more that can not be read, and each is named: one edge for all of them
	// would claim it too.
	hidden := group + "2/providers/x/y"
	in.Assignments = []Assignment{has("blobreader", group)}
	in.Resources = append(in.Resources, Resource{Node: hidden, ID: hidden, Type: model.NodeBucket, Kind: StorageAccount, Keys: hidden})
	if got := Evaluate(in); len(got.Edges) != maxEach+1 {
		t.Errorf("%d edges", len(got.Edges))
	}
	// All in reach, that one on a condition: the one edge is no surer than it.
	limited := has("blobreader", hidden)
	limited.Condition = "@Resource[...]"
	in.Assignments = append(in.Assignments, limited)
	if got := Evaluate(in); len(got.Edges) != 1 || !model.Bool(got.Edges[0].Properties, model.PropConditional) {
		t.Errorf("%d edges: %+v", len(got.Edges), got.Edges[0])
	}
}
