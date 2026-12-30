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
