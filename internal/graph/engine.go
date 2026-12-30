// Package graph builds the attack graph, judges it against the static rules and
// stores the result.
package graph

import (
	"cmp"
	"maps"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

const maxPaths = 10_000

type edgeKey struct {
	from, to string
	typ      model.EdgeType
	// One image can hold the same CVE in several packages, and one container can
	// mount the same host path at several targets.
	pkg, version, target string
}

func compareKeys(a, b edgeKey) int {
	return cmp.Or(
		cmp.Compare(a.from, b.from),
		cmp.Compare(a.to, b.to),
		cmp.Compare(a.typ, b.typ),
		cmp.Compare(a.pkg, b.pkg),
		cmp.Compare(a.version, b.version),
		cmp.Compare(a.target, b.target),
	)
}

// Graph is a directed graph. It is not safe for concurrent writes.
type Graph struct {
	nodes map[string]model.Node
	edges map[edgeKey]model.Edge
	out   map[string][]edgeKey
}

func New() *Graph {
	return &Graph{
		nodes: map[string]model.Node{},
		edges: map[edgeKey]model.Edge{},
		out:   map[string][]edgeKey{},
	}
}

// AddNode adds a node, or merges it into the node with the same id.
func (g *Graph) AddNode(n model.Node) {
	old, ok := g.nodes[n.ID]
	if !ok {
		n.Properties = maps.Clone(n.Properties)
		g.nodes[n.ID] = n
		return
	}
	old.Type = cmp.Or(old.Type, n.Type)
	old.Label = cmp.Or(old.Label, n.Label)
	old.Properties = merge(old.Properties, n.Properties)
	g.nodes[n.ID] = old
}

// AddEdge adds an edge, or merges it into the same edge added before.
func (g *Graph) AddEdge(e model.Edge) {
	k := edgeKey{
		from: e.From, to: e.To, typ: e.Type,
		pkg:     model.String(e.Properties, model.PropPackage),
		version: model.String(e.Properties, model.PropVersion),
		target:  model.String(e.Properties, model.PropTarget),
	}
	old, ok := g.edges[k]
	if !ok {
		e.Properties = maps.Clone(e.Properties)
		g.edges[k] = e
		i, _ := slices.BinarySearchFunc(g.out[e.From], k, compareKeys)
		g.out[e.From] = slices.Insert(g.out[e.From], i, k)
		return
	}
	old.Properties = merge(old.Properties, e.Properties)
	g.edges[k] = old
}

// merge lets later values win, except that a severity never drops and a path
// once marked sensitive or writable stays so.
func merge(into, from map[string]any) map[string]any {
	if into == nil {
		return maps.Clone(from)
	}
	for k, v := range from {
		switch k {
		case model.PropSeverity:
			if model.SeverityRank(model.String(from, k)) < model.SeverityRank(model.String(into, k)) {
				continue
			}
		case model.PropSensitive, model.PropReadWrite:
			if model.Bool(into, k) {
				continue
			}
		}
		into[k] = v
	}
	return into
}

func (g *Graph) Node(id string) (model.Node, bool) {
	n, ok := g.nodes[id]
	return n, ok
}

// Nodes returns every node, sorted by id.
func (g *Graph) Nodes() []model.Node {
	var out []model.Node
	for _, id := range slices.Sorted(maps.Keys(g.nodes)) {
		out = append(out, g.nodes[id])
	}
	return out
}

// NodesOfType returns the nodes of one type, sorted by id.
func (g *Graph) NodesOfType(t model.NodeType) []model.Node {
	return slices.DeleteFunc(g.Nodes(), func(n model.Node) bool { return n.Type != t })
}

// Edges returns every edge in a stable order.
func (g *Graph) Edges() []model.Edge {
	var out []model.Edge
	for _, k := range slices.SortedFunc(maps.Keys(g.edges), compareKeys) {
		out = append(out, g.edges[k])
	}
	return out
}

// Out returns the edges leaving a node, sorted by destination. With types given,
// only edges of those types are returned.
func (g *Graph) Out(id string, types ...model.EdgeType) []model.Edge {
	var out []model.Edge
	for _, k := range g.out[id] {
		if len(types) == 0 || slices.Contains(types, k.typ) {
			out = append(out, g.edges[k])
		}
	}
	return out
}

// ShortestPath returns the node ids of a shortest path (breadth first), or nil
// when to cannot be reached from from.
func (g *Graph) ShortestPath(from, to string) []string {
	if _, ok := g.nodes[from]; !ok {
		return nil
	}
	prev := map[string]string{from: ""}
	queue := []string{from}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if id == to {
			path := []string{id}
			for id != from {
				id = prev[id]
				path = append(path, id)
			}
			slices.Reverse(path)
			return path
		}
		for _, k := range g.out[id] {
			if _, seen := prev[k.to]; !seen {
				prev[k.to] = id
				queue = append(queue, k.to)
			}
		}
	}
	return nil
}

// Paths returns the paths (depth first, no node twice) that start at from and go
// as far as they can, with at most maxDepth edges each. truncated reports that
// the depth limit or the limit on the number of paths left something out.
func (g *Graph) Paths(from string, maxDepth int) (paths [][]string, truncated bool) {
	if _, ok := g.nodes[from]; !ok {
		return nil, false
	}
	onPath := map[string]bool{from: true}
	path := []string{from}
	full := false
	var walk func(string)
	walk = func(id string) {
		extended := false
		last := ""
		for _, k := range g.out[id] {
			if full {
				return
			}
			if onPath[k.to] || k.to == last {
				continue
			}
			last = k.to
			if len(path) > maxDepth {
				truncated = true
				break
			}
			extended = true
			onPath[k.to] = true
			path = append(path, k.to)
			walk(k.to)
			path = path[:len(path)-1]
			delete(onPath, k.to)
		}
		if extended || len(path) == 1 {
			return
		}
		if len(paths) == maxPaths {
			truncated, full = true, true
			return
		}
		paths = append(paths, slices.Clone(path))
	}
	walk(from)
	return paths, truncated
}
