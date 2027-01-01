// Package graph merges what the scans of a workspace saw into one attack graph,
// links the same thing seen by two sources, judges the graph against the rules
// and stores the result.
package graph

import (
	"cmp"
	"maps"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

type edgeKey struct {
	from, to string
	typ      model.EdgeType
	// One image can hold the same CVE in several packages, one container can mount
	// the same host path at several targets, and one identity can have a right on
	// several types of resource of an account.
	pkg, version, target, allOf string
}

func keyOf(e model.Edge) edgeKey {
	return edgeKey{
		from: e.From, to: e.To, typ: e.Type,
		pkg:     model.String(e.Properties, model.PropPackage),
		version: model.String(e.Properties, model.PropVersion),
		target:  model.String(e.Properties, model.PropTarget),
		allOf:   model.String(e.Properties, model.PropAllOf),
	}
}

func compareKeys(a, b edgeKey) int {
	return cmp.Or(
		cmp.Compare(a.from, b.from),
		cmp.Compare(a.to, b.to),
		cmp.Compare(a.typ, b.typ),
		cmp.Compare(a.pkg, b.pkg),
		cmp.Compare(a.version, b.version),
		cmp.Compare(a.target, b.target),
		cmp.Compare(a.allOf, b.allOf),
	)
}

// Graph is a directed graph. It is not safe for concurrent use.
type Graph struct {
	nodes   map[string]model.Node
	readers map[string][]string // node id to the keys of the sources that read it
	edges   map[edgeKey]model.Edge
	out     adjacency
	in      adjacency
	limits  []string // what linking left out, in words
}

func New() *Graph {
	return &Graph{
		nodes:   map[string]model.Node{},
		readers: map[string][]string{},
		edges:   map[edgeKey]model.Edge{},
		out:     newAdjacency(),
		in:      newAdjacency(),
	}
}

// adjacency lists the edges at each node. A list is sorted when it is first
// read after a change.
type adjacency struct {
	keys  map[string][]edgeKey
	dirty map[string]bool
}

func newAdjacency() adjacency {
	return adjacency{keys: map[string][]edgeKey{}, dirty: map[string]bool{}}
}

func (a adjacency) add(id string, k edgeKey) {
	a.keys[id] = append(a.keys[id], k)
	a.dirty[id] = true
}

// at returns the edges at a node that are still in the graph. An edge that was
// removed stays in the list until then, which keeps removing many of them cheap.
func (a adjacency) at(id string, edges map[edgeKey]model.Edge) []edgeKey {
	if a.dirty[id] {
		keys := slices.DeleteFunc(a.keys[id], func(k edgeKey) bool {
			_, ok := edges[k]
			return !ok
		})
		slices.SortFunc(keys, compareKeys)
		a.keys[id] = slices.Compact(keys)
		delete(a.dirty, id)
	}
	return a.keys[id]
}

func isStub(n model.Node) bool { return model.Bool(n.Properties, model.PropStub) }

// AddNode adds a node, or merges it into the node with the same id. A stub never
// changes a node, and a node that was read replaces a stub.
func (g *Graph) AddNode(n model.Node) { g.addNode(n, "") }

func (g *Graph) addNode(n model.Node, source string) {
	old, ok := g.nodes[n.ID]
	switch {
	case !ok, isStub(old) && !isStub(n):
		n.Properties = maps.Clone(n.Properties)
		g.nodes[n.ID] = n
		g.readers[n.ID] = []string{source}
	case isStub(n):
	default:
		old.Type = cmp.Or(old.Type, n.Type)
		old.Label = cmp.Or(old.Label, n.Label)
		old.Properties = merge(old.Properties, n.Properties)
		g.nodes[n.ID] = old
		g.addReaders(n.ID, source)
	}
}

func (g *Graph) addReaders(id string, sources ...string) {
	for _, s := range sources {
		if !slices.Contains(g.readers[id], s) {
			g.readers[id] = append(g.readers[id], s)
		}
	}
}

// AddEdge adds an edge, or merges it into the same edge added before. Edges may
// share their properties, so those are copied before they change.
func (g *Graph) AddEdge(e model.Edge) {
	k := keyOf(e)
	old, ok := g.edges[k]
	if !ok {
		g.edges[k] = e
		g.out.add(e.From, k)
		g.in.add(e.To, k)
		return
	}
	// Two ways to the same right: one without a condition is enough.
	free := !model.Bool(old.Properties, model.PropConditional) || !model.Bool(e.Properties, model.PropConditional)
	old.Properties = merge(maps.Clone(old.Properties), e.Properties)
	if free {
		delete(old.Properties, model.PropConditional)
		delete(old.Properties, model.PropCondition)
	}
	g.edges[k] = old
}

func (g *Graph) removeEdge(k edgeKey) {
	if _, ok := g.edges[k]; !ok {
		return
	}
	delete(g.edges, k)
	g.out.dirty[k.from] = true
	g.in.dirty[k.to] = true
}

// set changes one property of a node that is in the graph.
func (g *Graph) set(id, property string, value any) {
	n, ok := g.nodes[id]
	if !ok {
		return
	}
	if n.Properties == nil {
		n.Properties = map[string]any{}
	}
	n.Properties[property] = value
	g.nodes[id] = n
}

// join makes two nodes one. The edges of drop move to keep, and its properties
// fill in what keep does not say.
func (g *Graph) join(keep, drop string) {
	k, okKeep := g.nodes[keep]
	d, okDrop := g.nodes[drop]
	if keep == drop || !okKeep || !okDrop {
		return
	}
	switch {
	case isStub(d):
	case isStub(k):
		delete(k.Properties, model.PropStub)
		g.readers[keep] = g.readers[drop]
	default:
		g.addReaders(keep, g.readers[drop]...)
	}
	if k.Properties == nil {
		k.Properties = map[string]any{}
	}
	for name, v := range d.Properties {
		if _, has := k.Properties[name]; !has && name != model.PropStub {
			k.Properties[name] = v
		}
	}
	g.nodes[keep] = k
	for _, e := range slices.Concat(g.Out(drop), g.In(drop)) {
		g.removeEdge(keyOf(e))
		if e.From == drop {
			e.From = keep
		}
		if e.To == drop {
			e.To = keep
		}
		if e.From != e.To {
			g.AddEdge(e)
		}
	}
	delete(g.nodes, drop)
	delete(g.readers, drop)
}

// merge lets later values win, except that a severity never drops, a path once
// marked sensitive or writable stays so, and a finished vulnerability scan is
// not undone by one that failed.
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
		case model.PropCVEScan, model.PropDataScan:
			if model.String(into, k) == model.CVEScanOK {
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

// NodesOfType returns the nodes of the types, sorted by id.
func (g *Graph) NodesOfType(types ...model.NodeType) []model.Node {
	var out []model.Node
	for _, n := range g.nodes {
		if slices.Contains(types, n.Type) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b model.Node) int { return cmp.Compare(a.ID, b.ID) })
	return out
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
	return g.pick(g.out.at(id, g.edges), types)
}

// In returns the edges that lead to a node, sorted by where they start.
func (g *Graph) In(id string, types ...model.EdgeType) []model.Edge {
	return g.pick(g.in.at(id, g.edges), types)
}

func (g *Graph) pick(keys []edgeKey, types []model.EdgeType) []model.Edge {
	var out []model.Edge
	for _, k := range keys {
		if len(types) == 0 || slices.Contains(types, k.typ) {
			out = append(out, g.edges[k])
		}
	}
	return out
}

// Source returns the key of the source that read a node first, or "".
func (g *Graph) Source(id string) string {
	if r := g.readers[id]; len(r) > 0 {
		return r[0]
	}
	return ""
}

// Touches reports whether a finding is about something the source read: the
// resource to fix or a step of the path. What many sources share, such as the
// internet or a vulnerability, says nothing about the source.
func (g *Graph) Touches(f model.Finding, source string) bool {
	return slices.ContainsFunc(append([]string{f.Resource}, f.Path...), func(id string) bool {
		return model.ResourceKind(id) != "" && slices.Contains(g.readers[id], source)
	})
}

// Label returns what to call a node.
func (g *Graph) Label(id string) string {
	return nameOf(g.nodes[id], id)
}

func nameOf(n model.Node, id string) string {
	if n.Label != "" {
		return n.Label
	}
	if c := model.ContainerIDFromNode(id); c != "" {
		return model.ShortID(c)
	}
	return id
}
