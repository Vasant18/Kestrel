package server

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxNeighbours = 200
	unusedAfter   = 90 // days without a use
)

// Answers about a property. A property that is absent is unknown, never no.
const (
	yes     = "yes"
	no      = "no"
	unknown = "unknown"
)

func answer(p map[string]any, key string) string {
	v, known := model.KnownBool(p, key)
	switch {
	case !known:
		return unknown
	case v:
		return yes
	}
	return no
}

// The types of which it makes sense to ask whether they are reachable from the
// internet, or open to anyone.
var (
	canBeExposed = map[model.NodeType]bool{model.NodeMachine: true, model.NodeContainer: true, model.NodeWorkload: true,
		model.NodeFunction: true, model.NodeLoadBalancer: true, model.NodeDatabase: true, model.NodeCluster: true}
	canBePublic = map[model.NodeType]bool{model.NodeBucket: true, model.NodeDatabase: true, model.NodeSnapshot: true,
		model.NodeQueue: true, model.NodeFunction: true, model.NodeCluster: true, model.NodeAIService: true, model.NodeRegistry: true}
)

type resourceRow struct {
	ID       string         `json:"id"`
	Label    string         `json:"label"`
	Type     model.NodeType `json:"type"`
	Source   string         `json:"source,omitempty"`
	Region   string         `json:"region,omitempty"`
	Exposed  string         `json:"internet_exposed,omitempty"` // yes, no or unknown; empty: does not apply
	Public   string         `json:"public,omitempty"`
	NotRead  bool           `json:"not_read,omitempty"` // only named by a source
	Findings int            `json:"findings"`           // open ones about it
}

// row describes a node. A node only named by a source has no answers.
func (v *view) row(n model.Node, findings map[string]int) resourceRow {
	r := resourceRow{ID: n.ID, Label: v.label(n.ID), Type: n.Type, Source: v.source[n.ID],
		Region: model.String(n.Properties, model.PropRegion), NotRead: model.Bool(n.Properties, model.PropStub), Findings: findings[n.ID]}
	if canBeExposed[n.Type] {
		r.Exposed = answer(n.Properties, model.PropExposed)
	}
	if canBePublic[n.Type] {
		r.Public = answer(n.Properties, model.PropPublic)
	}
	return r
}

// named by reports whether a finding is about a node: the one to fix, or one on
// its path. Every path from outside has the internet, which says nothing of it.
func namedBy(f model.Finding, id string) bool {
	return id != model.InternetID && (f.Resource == id || slices.Contains(f.Path, id))
}

// about counts the open findings of each resource.
func about(findings []model.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range open(findings) {
		ids := slices.Concat(f.Path, []string{f.Resource})
		slices.Sort(ids)
		for _, id := range slices.Compact(ids) {
			if id != "" && namedBy(f, id) {
				out[id]++
			}
		}
	}
	return out
}

type count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func counted(m map[string]int) []count {
	out := []count{}
	for name, n := range m {
		out = append(out, count{name, n})
	}
	slices.SortFunc(out, func(a, b count) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (s *server) resources(w http.ResponseWriter, r *http.Request, sc scope) {
	p, ok := pageOf(w, r)
	if !ok {
		return
	}
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	q := r.URL.Query()
	text := strings.ToLower(q.Get("q"))
	types, sources := map[string]int{}, map[string]int{}
	var matched []model.Node
	for _, n := range v.nodes {
		if n.ID == model.InternetID {
			continue
		}
		source := v.source[n.ID]
		types[string(n.Type)]++
		if source != "" {
			sources[source]++
		}
		switch {
		case q.Get("type") != "" && string(n.Type) != q.Get("type"):
		case q.Get("source") != "" && source != q.Get("source"):
		case !contains(text, n.ID, n.Label):
		default:
			matched = append(matched, n)
		}
	}
	findings := about(st.e.Findings)
	rows := []resourceRow{}
	for _, n := range cut(matched, p) {
		rows = append(rows, v.row(n, findings))
	}
	writeJSON(w, struct {
		head
		Resources []resourceRow `json:"resources"`
		Total     int           `json:"total"`
		Limit     int           `json:"limit"`
		Offset    int           `json:"offset"`
		Types     []count       `json:"types"`
		Sources   []count       `json:"sources"`
	}{h, rows, len(matched), p.limit, p.offset, counted(types), counted(sources)})
}

type neighbour struct {
	Direction   string         `json:"direction"` // out: from this resource; in: to it
	Edge        model.EdgeType `json:"edge"`
	ID          string         `json:"id"`
	Label       string         `json:"label"`
	Type        model.NodeType `json:"type"`
	Conditional bool           `json:"conditional,omitempty"`
	Condition   string         `json:"condition,omitempty"`
	Scope       string         `json:"scope,omitempty"`
	Ports       []string       `json:"ports,omitempty"`
}

func (v *view) neighbour(direction string, e model.Edge) neighbour {
	other := e.To
	if direction == "in" {
		other = e.From
	}
	return neighbour{
		Direction: direction, Edge: e.Type, ID: other, Label: v.label(other), Type: v.byID[other].Type,
		Conditional: model.Bool(e.Properties, model.PropConditional),
		Condition:   model.String(e.Properties, model.PropCondition),
		Scope:       model.String(e.Properties, model.PropScope),
		Ports:       model.Strings(e.Properties, model.PropPorts),
	}
}

func (s *server) resource(w http.ResponseWriter, r *http.Request, sc scope) {
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	n, found := v.lookup(r.URL.Query().Get("id"))
	if !found {
		http.Error(w, "there is no such resource", http.StatusNotFound)
		return
	}
	neighbours := []neighbour{}
	total := 0
	seen := map[neighbourKey]bool{}
	add := func(direction string, edges []model.Edge) {
		for _, e := range edges {
			nb := v.neighbour(direction, e)
			// One image may hold a CVE in several packages: one neighbour.
			key := neighbourKey{direction, nb.Edge, nb.ID}
			if seen[key] {
				continue
			}
			seen[key] = true
			total++
			if len(neighbours) < maxNeighbours {
				neighbours = append(neighbours, nb)
			}
		}
	}
	add("in", v.in[n.ID])
	add("out", v.out[n.ID])

	findings := []summary{}
	for _, f := range open(st.e.Findings) {
		if namedBy(f, n.ID) && len(findings) < maxShown {
			findings = append(findings, summarize(v, f, st.e.TakenAt))
		}
	}
	writeJSON(w, struct {
		head
		Resource   resourceRow    `json:"resource"`
		Properties map[string]any `json:"properties"`
		Neighbours []neighbour    `json:"neighbours"`
		Total      int            `json:"neighbours_total"`
		Findings   []summary      `json:"findings"`
	}{h, v.row(n, about(st.e.Findings)), orEmptyMap(n.Properties), neighbours, total, findings})
}

type neighbourKey struct {
	direction string
	edge      model.EdgeType
	id        string
}

func orEmptyMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

type identityRow struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Kind       string   `json:"kind,omitempty"`
	Source     string   `json:"source,omitempty"`
	NotRead    bool     `json:"not_read,omitempty"`
	Admin      string   `json:"admin"` // yes, no or unknown, as the next four
	Escalates  string   `json:"escalates"`
	External   string   `json:"external"`
	Unused     string   `json:"unused"`
	MFA        string   `json:"mfa"`
	LastUsed   string   `json:"last_used_at,omitempty"`
	Escalation []string `json:"escalation,omitempty"`
}

// unused says whether an identity has not been used for 90 days.
func unused(p map[string]any, at time.Time) string {
	if days, known := model.Number(p, model.PropUnusedDays); known {
		if days >= unusedAfter {
			return yes
		}
		return no
	}
	if last, known := model.Time(p, model.PropLastUsedAt); known {
		if at.Sub(last) >= unusedAfter*24*time.Hour {
			return yes
		}
		return no
	}
	return unknown
}

type tally struct {
	Yes     int `json:"yes"`
	Unknown int `json:"unknown"`
}

func (s *server) identities(w http.ResponseWriter, r *http.Request, sc scope) {
	p, ok := pageOf(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := q.Get("filter")
	if !slices.Contains([]string{"", "admin", "escalates", "external", "unused"}, filter) {
		http.Error(w, "filter is admin, escalates, external or unused", http.StatusBadRequest)
		return
	}
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	at := s.now()
	text := strings.ToLower(q.Get("q"))
	counts := map[string]*tally{"admin": {}, "escalates": {}, "external": {}, "unused": {}}
	all := 0
	var matched []identityRow
	for _, n := range v.nodes {
		if n.Type != model.NodeIdentity {
			continue
		}
		row := identityRow{
			ID: n.ID, Label: v.label(n.ID), Kind: model.String(n.Properties, model.PropIdentityKind),
			Source: v.source[n.ID], NotRead: model.Bool(n.Properties, model.PropStub),
			Admin: answer(n.Properties, model.PropAdmin), Escalates: answer(n.Properties, model.PropEscalates),
			External: answer(n.Properties, model.PropExternal), Unused: unused(n.Properties, at),
			MFA: answer(n.Properties, model.PropMFA), LastUsed: model.String(n.Properties, model.PropLastUsedAt),
			Escalation: model.Strings(n.Properties, model.PropEscalation),
		}
		all++
		answers := map[string]string{"admin": row.Admin, "escalates": row.Escalates, "external": row.External, "unused": row.Unused}
		for name, a := range answers {
			switch a {
			case yes:
				counts[name].Yes++
			case unknown:
				counts[name].Unknown++
			}
		}
		// A filter keeps what is so, and what may be: an identity that could not
		// be judged must not drop out of the list of administrators unseen.
		if (filter == "" || answers[filter] != no) && contains(text, n.ID, n.Label) {
			matched = append(matched, row)
		}
	}
	if filter != "" {
		rank := func(row identityRow) int {
			a := map[string]string{"admin": row.Admin, "escalates": row.Escalates, "external": row.External, "unused": row.Unused}[filter]
			if a == yes {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(matched, func(a, b identityRow) int { return cmp.Compare(rank(a), rank(b)) })
	}
	writeJSON(w, struct {
		head
		Identities []identityRow     `json:"identities"`
		Total      int               `json:"total"`
		Limit      int               `json:"limit"`
		Offset     int               `json:"offset"`
		All        int               `json:"all"`
		Counts     map[string]*tally `json:"counts"`
	}{h, cut(matched, p), len(matched), p.limit, p.offset, all, counts})
}
