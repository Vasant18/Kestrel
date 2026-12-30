package graph

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func chain(edges ...string) *Graph {
	g := New()
	for _, e := range edges {
		from, to := e[:1], e[1:]
		g.AddNode(model.Node{ID: from})
		g.AddNode(model.Node{ID: to})
		g.AddEdge(model.Edge{From: from, To: to, Type: model.EdgeExposes})
	}
	return g
}

func TestShortestPath(t *testing.T) {
	g := chain("ab", "bc", "cd", "ad", "da", "xy")
	tests := []struct {
		from, to string
		want     []string
	}{
		{"a", "d", []string{"a", "d"}},
		{"a", "c", []string{"a", "b", "c"}},
		{"a", "a", []string{"a"}},
		{"a", "y", nil},
		{"nope", "a", nil},
	}
	for _, tt := range tests {
		if got := g.ShortestPath(tt.from, tt.to); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("ShortestPath(%s, %s) = %v, want %v", tt.from, tt.to, got, tt.want)
		}
	}
}

func TestPaths(t *testing.T) {
	g := chain("ab", "bc", "ca", "bd", "ae")
	tests := []struct {
		depth     int
		want      [][]string
		truncated bool
	}{
		{5, [][]string{{"a", "b", "c"}, {"a", "b", "d"}, {"a", "e"}}, false},
		{2, [][]string{{"a", "b", "c"}, {"a", "b", "d"}, {"a", "e"}}, false},
		{1, [][]string{{"a", "b"}, {"a", "e"}}, true},
		{0, nil, true},
	}
	for _, tt := range tests {
		got, truncated := g.Paths("a", tt.depth)
		if !reflect.DeepEqual(got, tt.want) || truncated != tt.truncated {
			t.Errorf("Paths(a, %d) = %v, %v; want %v, %v", tt.depth, got, truncated, tt.want, tt.truncated)
		}
	}
}

func TestPathsReportsTheLimit(t *testing.T) {
	g := New()
	g.AddNode(model.Node{ID: "a"})
	for i := range maxPaths + 1 {
		g.AddEdge(model.Edge{From: "a", To: fmt.Sprint(i), Type: model.EdgeHasCVE})
	}
	got, truncated := g.Paths("a", 3)
	if len(got) != maxPaths || !truncated {
		t.Errorf("Paths returned %d paths, truncated %v", len(got), truncated)
	}
}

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
