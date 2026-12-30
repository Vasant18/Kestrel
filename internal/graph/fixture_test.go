package graph

import (
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// cloud builds a scan of one source.
type cloud struct {
	source model.Source
	b      *model.Builder
}

func newCloud(kind, id string) *cloud {
	return &cloud{model.Source{Kind: kind, ID: id, Label: id}, model.NewBuilder()}
}

// node adds a resource whose id ends in name and returns the id.
func (c *cloud) node(t model.NodeType, name string, p props) string {
	id := model.ResourceID(t, c.source.Kind, name)
	c.b.Add(model.Node{ID: id, Type: t, Label: name, Properties: p})
	return id
}

func (c *cloud) shared(t model.NodeType, id, label string, p props) string {
	c.b.Add(model.Node{ID: id, Type: t, Label: label, Properties: p})
	return id
}

func (c *cloud) internet() string {
	return c.shared(model.NodeInternet, model.InternetID, model.InternetLabel, nil)
}

func (c *cloud) scan(warnings ...string) model.Scan {
	return *c.b.Scan(c.source, at, warnings)
}

func ruleSet(t *testing.T, text string) *rules.Set {
	t.Helper()
	s, err := rules.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hasEdge(g *Graph, from string, typ model.EdgeType, to string) bool {
	for _, e := range g.Out(from, typ) {
		if e.To == to {
			return true
		}
	}
	return false
}

func property(t *testing.T, g *Graph, id, name string) any {
	t.Helper()
	n, ok := g.Node(id)
	if !ok {
		t.Fatalf("there is no node %s", id)
	}
	return n.Properties[name]
}
