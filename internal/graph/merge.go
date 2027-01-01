package graph

import (
	"cmp"
	"maps"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Assemble merges the scans of one workspace and links them. The result does not
// depend on the order of the scans.
func Assemble(scans []model.Scan) *Graph { return assemble(scans, maxLinks, maxLinkWork) }

func assemble(scans []model.Scan, links, work int) *Graph {
	g := New()
	g.AddNode(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	scans = slices.Clone(scans)
	slices.SortStableFunc(scans, func(a, b model.Scan) int { return cmp.Compare(a.Source.Key(), b.Source.Key()) })
	for _, s := range scans {
		for _, n := range s.Nodes {
			// A source only names what belongs to another kind of source.
			if !s.Source.Owns(n.ID) {
				n.Properties = maps.Clone(n.Properties)
				if n.Properties == nil {
					n.Properties = map[string]any{}
				}
				n.Properties[model.PropStub] = true
			}
			g.addNode(n, s.Source.Key())
		}
	}
	for _, s := range scans {
		for _, e := range s.Edges {
			g.AddEdge(e)
		}
	}
	linkScans(g, links, work)
	return g
}
