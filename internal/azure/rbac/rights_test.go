package rbac

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	top   = "/subscriptions/s1"
	mgmt  = "/providers/microsoft.management/managementgroups/top"
	set   = group + "/providers/microsoft.compute/virtualmachinescalesets/s"
	boxes = group + "/providers/microsoft.containerinstance/containergroups/g"
	app   = group + "/providers/microsoft.web/sites/w"
	held  = "p3"
)

var rightRoles = map[string]Role{
	"owner":      roles["owner"],
	"uaa":        roles["uaa"],
	"assigner":   roles["assigner"],
	"blobreader": roles["blobreader"],
	"clusteruser": {Name: "Cluster User", Permissions: block(
		"Microsoft.ContainerService/managedClusters/listClusterUserCredential/action", "", "", "")},
	"invoker": {Name: "Command invoker", Permissions: block(
		"Microsoft.ContainerService/managedClusters/runcommand/action", "", "", "")},
	"setwriter":   {Name: "Scale set writer", Permissions: block("Microsoft.Compute/virtualMachineScaleSets/write", "", "", "")},
	"groupwriter": {Name: "Container writer", Permissions: block("Microsoft.ContainerInstance/containerGroups/write", "", "", "")},
	"sitewriter":  {Name: "Site writer", Permissions: block("Microsoft.Web/sites/write", "", "", "")},
	"cosmoskeys":  {Name: "Keys", Permissions: block("Microsoft.DocumentDB/databaseAccounts/listKeys/action", "", "", "")},
}

func evaluate(res []Resource, denies []Deny, assignments ...Assignment) (Result, []string) {
	r := Evaluate(Input{Subscription: sub, Account: "account", Roles: rightRoles, Assignments: assignments, Denies: denies, Resources: res})
	return r, edges(r)
}

// A right that holds only under a condition is neither had nor not had.
func TestConditionalRights(t *testing.T) {
	conditional := func(role, scope string) Assignment {
		a := has(role, scope)
		a.Condition = "@Request[...]"
		return a
	}
	unsure := []Deny{{Name: "d", Scope: top, Principals: []string{Everyone}, Excluded: []string{"some-group"},
		Permissions: block("Microsoft.Authorization/*/write", "", "", "")}}
	certain := []Deny{{Name: "d", Scope: top, Principals: []string{Everyone},
		Permissions: block("Microsoft.Authorization/*/write", "", "", "")}}
	for _, c := range []struct {
		name                                     string
		assignments                              []Assignment
		denies                                   []Deny
		want                                     []string
		admin, maybeAdmin, escalates, maybeGrant bool
	}{
		{name: "administrator of access with a condition", assignments: []Assignment{conditional("uaa", top)},
			want: []string{"CONTROLS account ?"}, maybeGrant: true},
		{name: "the same under a deny that may not apply", assignments: []Assignment{has("uaa", top)}, denies: unsure,
			want: []string{"CONTROLS account ?"}, maybeGrant: true},
		{name: "owner with a condition", assignments: []Assignment{conditional("owner", top)},
			want: []string{"CONTROLS account ?"}, maybeAdmin: true, maybeGrant: true},
		{name: "owner under a deny that may not apply", assignments: []Assignment{has("owner", top)}, denies: unsure,
			want: []string{"CONTROLS account ?"}, maybeAdmin: true, maybeGrant: true},
		{name: "owner with a condition who certainly grants roles", assignments: []Assignment{conditional("owner", top), has("uaa", top)},
			want: []string{"CONTROLS account"}, maybeAdmin: true, escalates: true},
		{name: "owner from above, denied here", assignments: []Assignment{has("owner", mgmt)}, denies: certain},
	} {
		r, got := evaluate(nil, c.denies, c.assignments...)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		p := r.Principals[who]
		if p.Admin != c.admin || p.MaybeAdmin != c.maybeAdmin || p.Escalates != c.escalates || p.MaybeEscalates != c.maybeGrant {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
}

func TestClusterWithoutEntra(t *testing.T) {
	for _, c := range []struct {
		name   string
		role   string
		change func(*Resource)
		want   bool
	}{
		{"user credential", "clusteruser", func(*Resource) {}, true},
		{"user credential with Entra ID", "clusteruser", func(r *Resource) { r.Entra = true }, false},
		{"run command", "invoker", func(*Resource) {}, true},
		{"run command turned off", "invoker", func(r *Resource) { r.NoRunCommand = true }, false},
		{"run command runs as the caller", "invoker", func(r *Resource) { r.Entra = true }, false},
	} {
		cl := Resource{Node: "cluster", ID: cluster, Type: model.NodeCluster, Kind: Cluster}
		c.change(&cl)
		_, got := evaluate([]Resource{cl}, nil, has(c.role, top))
		if slices.Contains(got, "CONTROLS cluster") != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

func TestWritingAResourceRunsAsIt(t *testing.T) {
	system := func(id string, kind Kind) Resource {
		return Resource{Node: "r", ID: id, Type: model.NodeWorkload, Kind: kind, Holds: []string{held}}
	}
	given := system(boxes, ContainerGroup)
	given.Assigned = map[string]string{held: mi}
	for _, c := range []struct {
		name        string
		resource    Resource
		assignments []Assignment
		want        bool
	}{
		{"scale set", system(set, ScaleSet), []Assignment{has("setwriter", top)}, true},
		{"app", system(app, Site), []Assignment{has("sitewriter", top)}, true},
		{"container group with its own identity", system(boxes, ContainerGroup), []Assignment{has("groupwriter", top)}, true},
		// Deploying it again has to name the identity, which needs the right to.
		{"container group with a given identity", given, []Assignment{has("groupwriter", top)}, false},
		{"and the right to assign it", given, []Assignment{has("groupwriter", top), has("assigner", mi)}, true},
	} {
		_, got := evaluate([]Resource{c.resource}, nil, c.assignments...)
		if slices.Contains(got, "ASSUME "+NodeID(held)) != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

// One edge for a type stands for every node of the type in the subscription,
// also those that no role reaches this way, such as SQL servers among databases.
func TestGatheredOnlyWhenEveryNodeIsATarget(t *testing.T) {
	in := Input{Subscription: sub, Account: "account", Roles: rightRoles, Assignments: []Assignment{has("cosmoskeys", top)}}
	for i := range maxEach + 1 {
		id := fmt.Sprintf("%s/providers/microsoft.documentdb/databaseaccounts/c%d", group, i)
		in.Resources = append(in.Resources, Resource{Node: id, ID: id, Type: model.NodeDatabase, Kind: Cosmos, Keys: id})
	}
	in.Totals = map[model.NodeType]int{model.NodeDatabase: maxEach + 3}
	for _, e := range Evaluate(in).Edges {
		if e.Properties[model.PropAllOf] != nil {
			t.Fatalf("an edge to every database: %+v", e)
		}
	}
	in.Totals[model.NodeDatabase] = maxEach + 1
	if got := Evaluate(in).Edges; len(got) != 2 || got[0].Properties[model.PropAllOf] != "DATABASE" {
		t.Errorf("%d edges", len(got))
	}
}
