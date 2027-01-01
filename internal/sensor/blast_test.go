package sensor

import (
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestReachTags(t *testing.T) {
	ctr := model.ContainerNodeID(idA)
	node := func(id string, typ model.NodeType, props ...any) model.Node {
		p := map[string]any{model.PropAccount: "111122223333"}
		for i := 0; i+1 < len(props); i += 2 {
			p[props[i].(string)] = props[i+1]
		}
		return model.Node{ID: id, Type: typ, Label: id, Properties: p}
	}
	edge := func(from string, typ model.EdgeType, to string) model.Edge {
		return model.Edge{From: from, To: to, Type: typ}
	}
	const (
		machine  = "machine:aws:m"
		role     = "identity:aws:role"
		other    = "identity:aws:other"
		bucket   = "bucket:aws:b"
		account  = "account:aws:111122223333"
		cluster  = "cluster:kubernetes:c"
		sa       = "identity:kubernetes:sa"
		workload = "workload:kubernetes:w"
		secret   = "secret:x:KEY"
		class    = "data:pii"
	)
	nodes := func(extra ...model.Node) []model.Node {
		return append([]model.Node{
			node(ctr, model.NodeContainer, model.PropCVEScan, model.CVEScanOK),
			node(machine, model.NodeMachine), node(role, model.NodeIdentity), node(other, model.NodeIdentity),
			node(bucket, model.NodeBucket), node(account, model.NodeAccount), node(cluster, model.NodeCluster),
			node(secret, model.NodeSecret), node(class, model.NodeDataClass),
		}, extra...)
	}
	escape := []model.Edge{
		edge(ctr, model.EdgeRunsOn, machine),
		edge(ctr, model.EdgeCanEscape, machine),
		edge(machine, model.EdgeRunsAs, role),
	}
	with := func(base []model.Edge, more ...model.Edge) []model.Edge {
		return append(slices.Clone(base), more...)
	}
	allOf := func(from string, typ model.EdgeType, to, of string) model.Edge {
		return model.Edge{From: from, To: to, Type: typ, Properties: map[string]any{model.PropAllOf: of}}
	}

	tests := []struct {
		name  string
		nodes []model.Node
		edges []model.Edge
		want  []string
	}{
		{name: "out to the machine only", nodes: nodes(), edges: escape, want: []string{TagEscapes}},
		{name: "out, and the machine reads a store", nodes: nodes(),
			edges: with(escape, edge(role, model.EdgeCanRead, bucket)), want: []string{TagReachesData, TagEscapes}},
		{name: "out, two roles on, an administrator", nodes: nodes(),
			edges: with(escape, edge(role, model.EdgeCanAssume, other), edge(other, model.EdgeControls, account)),
			want:  []string{TagAdminAccount, TagEscapes}},
		{name: "the machine's role, without a way out", nodes: nodes(),
			edges: []model.Edge{edge(ctr, model.EdgeRunsOn, machine), edge(machine, model.EdgeRunsAs, role),
				edge(role, model.EdgeCanRead, bucket)},
			want: []string{}},
		{name: "the metadata service gives the machine's role", nodes: []model.Node{
			node(ctr, model.NodeContainer, model.PropCVEScan, model.CVEScanOK),
			node(machine, model.NodeMachine, model.PropMetadataReachable, true), node(role, model.NodeIdentity),
			node(bucket, model.NodeBucket)},
			edges: []model.Edge{edge(ctr, model.EdgeRunsOn, machine), edge(machine, model.EdgeRunsAs, role),
				edge(role, model.EdgeCanRead, bucket)},
			want: []string{TagReachesData}},
		{name: "a key in a variable", nodes: nodes(),
			edges: []model.Edge{edge(ctr, model.EdgeHasSecret, secret), edge(secret, model.EdgeOpensSecret, role),
				edge(role, model.EdgeCanRead, bucket)},
			want: []string{TagSecrets, TagReachesData}},
		{name: "data of a class", nodes: nodes(),
			edges: with(escape, edge(role, model.EdgeCanAssume, other), edge(other, model.EdgeHoldsData, class)),
			want:  []string{TagReachesData, TagEscapes}},
		{name: "every store of an account", nodes: nodes(),
			edges: with(escape, allOf(role, model.EdgeCanRead, account, "BUCKET")),
			want:  []string{TagReachesData, TagEscapes}},
		{name: "may become any identity of the account", nodes: nodes(),
			edges: with(escape, allOf(role, model.EdgeCanAssume, account, "IDENTITY"),
				edge(other, model.EdgeControls, account)),
			want: []string{TagAdminAccount, TagEscapes}},
		{name: "reading what is not a data store", nodes: nodes(),
			edges: with(escape, edge(role, model.EdgeCanRead, machine), edge(role, model.EdgeCanWrite, bucket)),
			want:  []string{TagEscapes}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags, _ := blastRadius(tt.nodes, tt.edges)
			if got := tags[idA]; !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}

	// The containers of a workload share its tags and its name.
	w := node(workload, model.NodeWorkload, model.PropCVEScan, model.CVEScanOK, model.PropIsRoot, true,
		model.PropContainerIDs, []any{idA, idB})
	w.Label = "shop/api"
	tags, names := blastRadius([]model.Node{w, node(sa, model.NodeIdentity), node(cluster, model.NodeCluster)},
		[]model.Edge{edge(workload, model.EdgeRunsAs, sa), edge(sa, model.EdgeControls, cluster)})
	for _, id := range []string{idA, idB} {
		if !slices.Equal(tags[id], []string{TagRoot, TagAdminAccount}) || names[id] != "shop/api" {
			t.Errorf("container of a workload: %v %q", tags[id], names[id])
		}
	}
	// One without the property has containers that are not known.
	w.Properties[model.PropContainerIDs] = nil
	if tags, _ := blastRadius([]model.Node{w}, nil); len(tags) != 0 {
		t.Errorf("tags for unknown containers: %v", tags)
	}
}
