package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

type edgeKey struct {
	from, to string
	kind     model.EdgeType
	allOf    model.NodeType
}

// way is the permissions behind an edge, the certain ones and the conditional.
type way struct {
	certain, conditional, notes []string
}

type collector struct {
	nodes    map[string]model.Node
	edges    map[edgeKey]*way
	props    map[string]map[string]any
	warnings map[string]bool
}

func newCollector() *collector {
	return &collector{map[string]model.Node{}, map[edgeKey]*way{}, map[string]map[string]any{}, map[string]bool{}}
}

func (c *collector) set(id, property string, value any) {
	if c.props[id] == nil {
		c.props[id] = map[string]any{}
	}
	c.props[id][property] = value
}

// link records one permission behind an edge. A maybe makes the edge
// conditional unless another permission gives it for certain.
func (c *collector) link(from string, kind model.EdgeType, to, via string, g grant) {
	c.record(edgeKey{from: from, to: to, kind: kind}, via, g)
}

func (c *collector) record(k edgeKey, via string, g grant) {
	if g.level == no || k.from == k.to {
		return
	}
	w := c.edges[k]
	if w == nil {
		w = &way{}
		c.edges[k] = w
	}
	if g.level == yes {
		w.certain = with(w.certain, via)
		return
	}
	w.conditional = with(w.conditional, via)
	for _, n := range g.notes {
		w.notes = with(w.notes, n)
	}
}

// with adds to a short list without repeating.
func with(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// listed joins names in order, keeping the text short.
func listed(out []string, separator string) string {
	slices.Sort(out)
	return model.Short(strings.Join(out, separator), 400)
}

func (c *collector) result() Result {
	out := Result{Properties: c.props}
	for _, n := range c.nodes {
		out.Nodes = append(out.Nodes, n)
	}
	slices.SortFunc(out.Nodes, func(a, b model.Node) int { return cmp.Compare(a.ID, b.ID) })
	for k, w := range c.edges {
		p := map[string]any{}
		if len(w.certain) > 0 {
			p[model.PropVia] = listed(w.certain, ", ")
		} else {
			p[model.PropVia] = listed(w.conditional, ", ")
			p[model.PropConditional] = true
			p[model.PropCondition] = listed(w.notes, "; ")
		}
		if k.allOf != "" {
			p[model.PropAllOf] = string(k.allOf)
		}
		out.Edges = append(out.Edges, model.Edge{From: k.from, To: k.to, Type: k.kind, Properties: p})
	}
	slices.SortFunc(out.Edges, func(a, b model.Edge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Type, b.Type),
			cmp.Compare(model.String(a.Properties, model.PropAllOf), model.String(b.Properties, model.PropAllOf)))
	})
	for w := range c.warnings {
		out.Warnings = append(out.Warnings, w)
	}
	slices.Sort(out.Warnings)
	return out
}
