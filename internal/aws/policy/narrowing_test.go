package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// What a boundary or a Deny leaves open may be a part of a set that no Allow of
// the identity singles out.
func TestNarrowingKeepsWhatIsLeft(t *testing.T) {
	get := allow("s3:GetObject", "*")
	spare := func(effect string, spared ...string) string {
		return `{"Effect":"` + effect + `","Action":"s3:*","NotResource":["` + strings.Join(spared, `","`) + `"]}`
	}
	cases := []struct {
		name     string
		identity []string
		boundary []string
		policy   []string
		read     string
	}{
		{name: "boundary of a prefix", identity: s(get), boundary: s(allow("s3:GetObject", bucket+"/reports/*")), read: "yes"},
		{name: "boundary of one object", identity: s(get), boundary: s(allow("s3:GetObject", bucket+"/reports/q1.csv")), read: "yes"},
		{name: "boundary of another bucket", identity: s(get), boundary: s(allow("s3:GetObject", "arn:aws:s3:::other/*")), read: "no"},
		{name: "boundary and identity overlap", identity: s(allow("s3:GetObject", bucket+"/*/public/*")), boundary: s(allow("s3:GetObject", bucket+"/reports/*")), read: "yes"},
		{name: "boundary and identity do not", identity: s(allow("s3:GetObject", bucket+"/logs/*")), boundary: s(allow("s3:GetObject", bucket+"/reports/*")), read: "no"},
		{name: "deny of all but a prefix", identity: s(get, spare("Deny", bucket, bucket+"/public/*")), read: "yes"},
		{name: "deny of all but the bucket itself", identity: s(get, spare("Deny", bucket)), read: "no"},
		{name: "two denies that spare different things", identity: s(get, spare("Deny", bucket+"/a/*"), spare("Deny", bucket+"/b/*")), read: "no"},
		{name: "two denies that spare a part in common", identity: s(get, spare("Deny", bucket+"/a/*"), spare("Deny", bucket+"/*.csv")), read: "yes"},
		{name: "deny in the boundary", identity: s(get), boundary: s(allow("*", "*"), spare("Deny", bucket+"/public/*")), read: "yes"},
		{name: "deny in the bucket policy", identity: s(get),
			policy: s(`{"Effect":"Deny","Principal":"*","Action":"s3:*","NotResource":"` + bucket + `/public/*"}`), read: "yes"},
		{name: "boundary, deny and identity together", identity: s(allow("s3:GetObject", bucket+"/*/2026/*"), spare("Deny", bucket+"/*.csv")),
			boundary: s(allow("s3:GetObject", bucket+"/reports/*")), read: "yes"},
	}
	for _, c := range cases {
		id := identity(t, alice, c.identity...)
		id.Boundary = docPtr(t, c.boundary)
		res := resource(t, bucket, c.policy)
		got := run([]Identity{id}, res)
		if g := edge(got, id.Node, model.EdgeCanRead, res.Node); g != c.read {
			t.Errorf("%s: read = %s, want %s", c.name, g, c.read)
		}
	}

	// The same for the permissions that lead to more.
	id := identity(t, alice, allow("iam:CreateAccessKey", "*"))
	id.Boundary = docPtr(t, s(allow("iam:CreateAccessKey", "arn:aws:iam::"+own+":user/ci-bot")))
	if g := flag(run([]Identity{id}), id.Node, model.PropEscalates); g != "true" {
		t.Errorf("a key for the one user the boundary leaves: escalates %s", g)
	}
}

func TestManyNamedPrefixes(t *testing.T) {
	res := resource(t, bucket, nil)
	var st []string
	for i := range 300 {
		st = append(st, allow("s3:PutObject", fmt.Sprintf("%s/in/%03d/*", bucket, i)))
	}
	st = append(st, allow("s3:GetObject", bucket+"/out/*"))
	id := identity(t, alice, st...)
	got := run([]Identity{id}, res)
	if g := edge(got, id.Node, model.EdgeCanRead, res.Node); g != "yes" || len(got.Warnings) != 0 {
		t.Errorf("statements of other actions count against the limit: %s, %v", g, got.Warnings)
	}

	// More names than are tried, with every one that was tried refused: the
	// answer is not "no".
	st = nil
	for i := range 900 {
		st = append(st, allow("s3:GetObject", fmt.Sprintf("%s/in/%04d/*", bucket, i)))
	}
	id = identity(t, alice, append(st, deny("s3:GetObject", bucket+"/in/0*"), deny("s3:GetObject", bucket+"/in/1*"))...)
	got = run([]Identity{id}, res)
	if g := edge(got, id.Node, model.EdgeCanRead, res.Node); g != "maybe" || len(got.Warnings) == 0 {
		t.Errorf("over the limit: %s, warnings %v", g, got.Warnings)
	}
}

// The graph takes all_of to mean every node of the type in the account, and RDS
// databases are of that type without being given to the evaluator.
func TestNoOneEdgeForDatabases(t *testing.T) {
	id := identity(t, alice, allow("dynamodb:*", "*"))
	var tables []Resource
	for i := range maxStores + 1 {
		tables = append(tables, resource(t, fmt.Sprintf("%s%d", table, i), nil))
	}
	got := run([]Identity{id}, tables...)
	kinds := []model.EdgeType{}
	for _, e := range got.Edges {
		if model.String(e.Properties, model.PropAllOf) != "" || !strings.HasPrefix(e.To, "database:") {
			t.Fatalf("an edge to more than the tables: %s %v", e.To, e.Properties)
		}
		kinds = append(kinds, e.Type)
	}
	slices.Sort(kinds)
	if len(got.Edges) != 2*(maxStores+1) || len(slices.Compact(kinds)) != 2 {
		t.Errorf("%d edges", len(got.Edges))
	}
}
