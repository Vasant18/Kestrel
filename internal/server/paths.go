package server

import (
	"cmp"
	"net/http"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The drawing of one finding is a chain from left to right. Each link says what
// leads to it from the one before, and what is weak about it.
type link struct {
	ID         string         `json:"id"`
	Label      string         `json:"label"`
	Type       model.NodeType `json:"type"`
	Via        *neighbour     `json:"via,omitempty"` // from the link before
	Weaknesses []neighbour    `json:"weaknesses"`
	OtherCVEs  int            `json:"other_cves,omitempty"`
}

// Edges to a weakness: they say what is wrong with a resource, and an attacker
// does not move along them.
var weakness = map[model.EdgeType]bool{
	model.EdgeHasCVE: true, model.EdgeHasSecret: true, model.EdgeHasIssue: true,
	model.EdgeMounts: true, model.EdgeHasKey: true,
}

// edge returns the edge from one node to another, a move before a weakness.
func (v *view) edge(from, to string) (model.Edge, bool) {
	var found model.Edge
	ok := false
	for _, e := range v.out[from] {
		if e.To != to {
			continue
		}
		// A way without a condition is told before one with.
		better := !ok || weakness[found.Type] && !weakness[e.Type] ||
			model.Bool(found.Properties, model.PropConditional) && !model.Bool(e.Properties, model.PropConditional) && !weakness[e.Type]
		if better {
			found, ok = e, true
		}
	}
	return found, ok
}

// chain lays a finding out. A node that hangs off an earlier one and leads
// nowhere further is a weakness of that one; the rest are the way.
func (v *view) chain(f model.Finding) []link {
	var out []link
	onward := func(i int) bool {
		for _, later := range f.Path[i+1:] {
			if e, ok := v.edge(f.Path[i], later); ok && !weakness[e.Type] {
				return true
			}
		}
		return false
	}
	placed := map[string]bool{}
	for i, id := range f.Path {
		if placed[id] {
			continue
		}
		placed[id] = true
		if i > 0 && !onward(i) {
			if at := slices.IndexFunc(out, func(l link) bool {
				e, ok := v.edge(l.ID, id)
				return ok && weakness[e.Type]
			}); at >= 0 {
				e, _ := v.edge(out[at].ID, id)
				out[at].Weaknesses = append(out[at].Weaknesses, v.neighbour("out", e))
				continue
			}
		}
		l := link{ID: id, Label: v.label(id), Type: v.byID[id].Type, Weaknesses: []neighbour{}}
		if len(out) > 0 {
			if e, ok := v.edge(out[len(out)-1].ID, id); ok {
				n := v.neighbour("out", e)
				l.Via = &n
			}
		}
		out = append(out, l)
	}
	for _, id := range f.Evidence {
		for i := range out {
			if e, ok := v.edge(out[i].ID, id); ok && !slices.ContainsFunc(out[i].Weaknesses, func(n neighbour) bool { return n.ID == id }) {
				out[i].Weaknesses = append(out[i].Weaknesses, v.neighbour("out", e))
				break
			}
		}
	}
	for i := range out {
		shown := map[string]bool{}
		for _, w := range out[i].Weaknesses {
			shown[w.ID] = true
		}
		others := map[string]bool{}
		for _, e := range v.out[out[i].ID] {
			if e.Type == model.EdgeHasCVE && !shown[e.To] {
				others[e.To] = true
			}
		}
		out[i].OtherCVEs = len(others)
	}
	return out
}

type graphResponse struct {
	head
	Containers int            `json:"containers"`
	Nodes      []model.Node   `json:"nodes"`
	Edges      []model.Edge   `json:"edges"`
	OtherCVEs  map[string]int `json:"other_cves"`
	Truncated  bool           `json:"truncated,omitempty"`
	Chain      []link         `json:"chain,omitempty"` // of the finding asked for
}

// graph returns the nodes on the paths of the open findings, or of one finding,
// with the edges between them.
func (s *server) graph(w http.ResponseWriter, r *http.Request, sc scope) {
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	findings := open(st.e.Findings)
	id := r.URL.Query().Get("finding")
	if id != "" {
		f, found := find(st.e.Findings, id)
		if !found {
			http.Error(w, "there is no such finding", http.StatusNotFound)
			return
		}
		findings = []model.Finding{f}
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	out := pathGraph(v, findings)
	out.head = h
	if id != "" {
		out.Chain = v.chain(findings[0])
	}
	writeJSON(w, out)
}

// pathGraph keeps the nodes that are on a finding's path, so that an image with
// thousands of vulnerabilities still draws, and counts the ones left out.
func pathGraph(v *view, findings []model.Finding) graphResponse {
	out := graphResponse{Containers: v.containers, Nodes: []model.Node{}, Edges: []model.Edge{}, OtherCVEs: map[string]int{}}
	onPath := map[string]bool{}
	for _, f := range findings {
		for _, id := range slices.Concat(f.Path, f.Evidence) {
			if _, ok := v.byID[id]; !ok || onPath[id] {
				continue
			}
			if len(onPath) >= maxGraph {
				out.Truncated = true
				continue
			}
			onPath[id] = true
		}
	}
	for _, n := range v.nodes {
		if !onPath[n.ID] {
			continue
		}
		out.Nodes = append(out.Nodes, n)
		seen := map[neighbourKey]bool{}
		left := map[string]bool{}
		for _, e := range v.out[n.ID] {
			key := neighbourKey{edge: e.Type, id: e.To}
			switch {
			case onPath[e.To] && !seen[key]:
				seen[key] = true
				out.Edges = append(out.Edges, e)
			case !onPath[e.To] && e.Type == model.EdgeHasCVE:
				left[e.To] = true
			}
		}
		if len(left) > 0 {
			out.OtherCVEs[n.ID] = len(left)
		}
	}
	slices.SortFunc(out.Edges, func(a, b model.Edge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Type, b.Type))
	})
	return out
}
