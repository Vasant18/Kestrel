package graph

import (
	"reflect"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestMerging(t *testing.T) {
	g := New()
	first := map[string]any{model.PropSeverity: model.SeverityCritical, model.PropSensitive: true}
	g.AddNode(model.Node{ID: "n", Properties: first})
	g.AddNode(model.Node{ID: "n", Label: "l", Properties: map[string]any{
		model.PropSeverity: model.SeverityLow, model.PropSensitive: false, model.PropTitle: "t"}})
	n, _ := g.Node("n")
	want := map[string]any{model.PropSeverity: model.SeverityCritical, model.PropSensitive: true, model.PropTitle: "t"}
	if n.Label != "l" || !reflect.DeepEqual(n.Properties, want) {
		t.Errorf("merged node = %+v", n)
	}
	if len(first) != 2 {
		t.Error("the caller's properties were changed")
	}
	for _, pkg := range []string{"libssl", "openssl", "libssl"} {
		g.AddEdge(model.Edge{From: "n", To: "m", Type: model.EdgeHasCVE, Properties: map[string]any{model.PropPackage: pkg}})
	}
	if len(g.Edges()) != 2 || len(g.Out("n", model.EdgeHasCVE)) != 2 || len(g.Out("n", model.EdgeMounts)) != 0 {
		t.Errorf("edges = %v", g.Edges())
	}
}

func TestAnEdgeThatIsTakenAwayIsGoneFromBothEnds(t *testing.T) {
	g := New()
	e := model.Edge{From: "a", To: "b", Type: model.EdgeRoutesTo}
	g.AddEdge(e)
	count := func(want int) {
		t.Helper()
		if out, in := len(g.Out("a")), len(g.In("b")); out != want || in != want {
			t.Errorf("%d edges out of a and %d into b, want %d", out, in, want)
		}
	}
	count(1)
	g.removeEdge(keyOf(e))
	count(0)
	g.AddEdge(e)
	count(1)

	// Taken away and put back without a look in between.
	g.removeEdge(keyOf(e))
	g.AddEdge(e)
	count(1)
}

func TestEdgesThatShareTheirPropertiesStayApart(t *testing.T) {
	g := New()
	shared := map[string]any{model.PropConditional: true}
	g.AddEdge(model.Edge{From: "a", To: "b", Type: model.EdgeCanRead, Properties: shared})
	g.AddEdge(model.Edge{From: "a", To: "c", Type: model.EdgeCanRead, Properties: shared})
	g.AddEdge(model.Edge{From: "a", To: "b", Type: model.EdgeCanRead})
	for _, e := range g.Out("a") {
		if got, want := model.Bool(e.Properties, model.PropConditional), e.To == "c"; got != want {
			t.Errorf("edge to %s conditional = %v, want %v", e.To, got, want)
		}
	}
}

func TestANodeThatWasOnlyNamedWasNotReadByWhoNamedIt(t *testing.T) {
	g := New()
	id := model.ResourceID(model.NodeMachine, "kubernetes", "kept")
	g.addNode(model.Node{ID: id, Type: model.NodeMachine, Properties: map[string]any{model.PropStub: true}}, "kubernetes:c")
	g.addNode(model.Node{ID: "read", Type: model.NodeMachine}, "aws:1")
	g.join(id, "read")
	if got := g.Source(id); got != "aws:1" {
		t.Errorf("source = %q", got)
	}
	if g.Touches(model.Finding{Resource: id}, "kubernetes:c") {
		t.Error("the source that only named it read it")
	}
}
