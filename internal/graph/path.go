package graph

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// maxSteps bounds the edges one evaluation may look at.
const maxSteps = 5_000_000

// certainty says how much of a path is settled. A search first looks for paths
// that are certain, then allows a policy condition, then what is not known.
type certainty int

const (
	certain     certainty = iota
	conditional           // holds if a policy condition is met
	unsettled             // a property on the way is not known
)

// link names an edge without its package, version or target: fixing it means
// fixing all of them.
type link struct {
	from, to string
	typ      model.EdgeType
}

// leg is one move of a rule with the weaknesses asked of where it ends.
type leg struct {
	step rules.Step
	has  []rules.Has
}

// landing is the judgement of a node as the end of a leg.
type landing struct {
	ok       rules.Truth
	missing  string
	evidence []model.Edge
}

// place is one point of a search.
type place struct {
	leg  int // legs done
	hops int // edges used in the next leg
	node string
}

// arrival is a place and how the search got there.
type arrival struct {
	place
	by       link // the edge in the graph
	parent   *arrival
	evidence []model.Edge
	missing  string
}

// paths searches a graph for one evaluation.
type paths struct {
	g     *Graph
	at    time.Time
	steps int
	// Nodes by type and account, for an edge that stands for a whole account.
	inAccount map[string][]string
	// skip is an edge the search has to do without; see cuts.
	skip link
}

func newPaths(g *Graph, at time.Time) *paths {
	p := &paths{g: g, at: at, steps: maxSteps, inAccount: map[string][]string{}}
	for _, n := range g.Nodes() {
		if account := model.String(n.Properties, model.PropAccount); account != "" {
			k := accountKey(n, account, string(n.Type))
			p.inAccount[k] = append(p.inAccount[k], n.ID)
		}
	}
	return p
}

func accountKey(n model.Node, account, nodeType string) string {
	return model.ResourceKind(n.ID) + "\x00" + account + "\x00" + nodeType
}

// next lists where the edges of the types lead from a node, with the edge
// behind each. An edge with all_of leads to every such node of the account.
func (p *paths) next(id string, types []model.EdgeType) []hop {
	var out []hop
	for _, e := range p.g.Out(id, types...) {
		by := link{e.From, e.To, e.Type}
		if by == p.skip {
			continue
		}
		free := !model.Bool(e.Properties, model.PropConditional)
		if t := model.String(e.Properties, model.PropAllOf); t != "" {
			account, _ := p.g.Node(e.To)
			for _, to := range p.inAccount[accountKey(account, model.String(account.Properties, model.PropAccount), t)] {
				out = append(out, hop{to, by, free})
			}
			continue
		}
		out = append(out, hop{e.To, by, free})
	}
	return out
}

type hop struct {
	to   string
	by   link
	free bool
}

// land judges a node as the end of a leg.
func (p *paths) land(l *leg, id string) landing {
	n, ok := p.g.Node(id)
	if !ok || !slices.Contains(l.step.Node, n.Type) {
		return landing{ok: rules.No}
	}
	answer, missing := rules.All(l.step.Where, rules.Properties(n.Properties), p.at)
	r := landing{ok: answer, missing: missing}
	for i := range l.has {
		if r.ok == rules.No {
			return r
		}
		answer, missing, e := p.weakness(n, &l.has[i])
		if answer < r.ok {
			r.ok, r.missing = answer, missing
		}
		if answer == rules.Yes {
			r.evidence = append(r.evidence, e)
		}
	}
	return r
}

// weakness looks for the worst edge that has asks for. Without a finished scan
// its absence is not known.
func (p *paths) weakness(n model.Node, h *rules.Has) (answer rules.Truth, missing string, worst model.Edge) {
	answer = rules.No
	switch {
	case h.Edge == model.EdgeHasCVE && model.String(n.Properties, model.PropCVEScan) != model.CVEScanOK:
		answer, missing = rules.Unknown, "vulnerabilities"
	case h.Edge == model.EdgeHoldsData && model.String(n.Properties, model.PropDataScan) != model.CVEScanOK:
		answer, missing = rules.Unknown, "what data it holds"
	}
	rank := -1
	for _, e := range p.g.Out(n.ID, h.Edge) {
		if (link{e.From, e.To, e.Type}) == p.skip {
			continue
		}
		to, _ := p.g.Node(e.To)
		get := rules.Properties(e.Properties, to.Properties)
		t, m := rules.All(h.Where, get, p.at)
		if t > answer {
			answer, missing = t, m
		}
		severity, _ := get(model.PropSeverity).(string)
		if t == rules.Yes && model.SeverityRank(severity) > rank {
			rank, worst = model.SeverityRank(severity), e
		}
	}
	return answer, missing, worst
}

// search goes breadth first from the starts through the legs and returns one
// shortest way to each node where the last leg can end. A node in avoid is never
// entered, except that an account may also be where the way ends: what is kept
// on it can open it. It returns nil when the steps of the evaluation are used up.
func (p *paths) search(starts []*arrival, legs []leg, avoid string, limit certainty, seenLandings map[place]landing) []*arrival {
	var ends []*arrival
	seen := map[place]bool{}
	queue := slices.Clone(starts)
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if at.leg == len(legs) {
			ends = append(ends, at)
			continue
		}
		l := &legs[at.leg]
		for _, h := range p.next(at.node, l.step.Edge) {
			if p.steps--; p.steps < 0 {
				return nil
			}
			if h.to == model.InternetID || !h.free && limit < conditional {
				continue
			}
			back := h.to == avoid
			if back && (at.leg != len(legs)-1 || !p.isAccount(h.to)) {
				continue
			}
			on := place{at.leg, at.hops + 1, h.to}
			if !back && on.hops < l.step.Hops && !seen[on] {
				seen[on] = true
				queue = append(queue, &arrival{place: on, by: h.by, parent: at})
			}
			done := place{at.leg + 1, 0, h.to}
			if seen[done] {
				continue
			}
			end, ok := seenLandings[done]
			if !ok {
				end = p.land(l, h.to)
				seenLandings[done] = end
			}
			if end.ok == rules.Yes || end.ok == rules.Unknown && limit == unsettled {
				seen[done] = true
				queue = append(queue, &arrival{place: done, by: h.by, parent: at, evidence: end.evidence, missing: end.missing})
			}
		}
	}
	return ends
}

// plan is a path rule split at its subject.
type plan struct {
	start    leg
	to, from []leg // up to the subject, and on from there
	subject  []model.NodeType
}

func split(r *rules.PathRule) plan {
	var legs []leg
	subject := -1
	for _, s := range r.Path {
		if s.Has != nil {
			last := &legs[len(legs)-1]
			last.has = append(last.has, *s.Has)
			continue
		}
		if s.Subject {
			subject = len(legs)
		}
		legs = append(legs, leg{step: s})
	}
	if subject < 0 {
		subject = 0
		if len(legs) > 1 && slices.Contains(legs[0].step.Node, model.NodeInternet) {
			subject = 1
		}
	}
	return plan{legs[0], legs[1 : subject+1], legs[subject+1:], legs[subject].step.Node}
}

// match is what a rule found for one subject.
type match struct {
	subject string
	sure    certainty
	ends    []*arrival // nearest first, all of the same certainty
}

// matches returns the subjects of a rule. With only given, no others are tried.
func (p *paths) matches(r *rules.PathRule, only map[string]bool) []match {
	pl := split(r)
	found := map[string]bool{}
	var out []match
	toSubject, fromSubject := map[place]landing{}, map[place]landing{}
	for sure := certain; sure <= unsettled; sure++ {
		var starts []*arrival
		for _, n := range p.g.NodesOfType(pl.start.step.Node...) {
			end := p.land(&pl.start, n.ID)
			if end.ok == rules.Yes || end.ok == rules.Unknown && sure == unsettled {
				starts = append(starts, &arrival{place: place{node: n.ID}, evidence: end.evidence, missing: end.missing})
			}
		}
		for _, s := range p.search(starts, pl.to, "", sure, toSubject) {
			if found[s.node] || only != nil && !only[s.node] {
				continue
			}
			at := *s
			at.place = place{node: s.node}
			ends := p.search([]*arrival{&at}, pl.from, s.node, sure, fromSubject)
			if len(ends) > 0 {
				found[s.node] = true
				out = append(out, match{s.node, sure, ends})
			}
		}
	}
	slices.SortFunc(out, func(a, b match) int { return cmp.Compare(a.subject, b.subject) })
	return out
}

type ruleMatch struct {
	rule *rules.PathRule
	match
}

// path applies one path rule.
func (e *evaluator) path(p *paths, r *rules.PathRule) {
	check := model.Check{RuleID: r.ID}
	if p.steps < 0 {
		e.warn("%s was not judged: the evaluation reached its limit of %d steps", r.ID, maxSteps)
		check.Unknown = 1
		e.checks = append(e.checks, check)
		return
	}
	var unknown []string
	missing := ""
	for _, m := range p.matches(r, nil) {
		e.matches = append(e.matches, ruleMatch{r, m})
		n, _ := e.g.Node(m.subject)
		if m.sure == unsettled {
			check.Unknown++
			unknown = append(unknown, nameOf(n, n.ID))
			missing = cmp.Or(missing, missingOn(m.ends[0]))
			continue
		}
		steps := trace(m.ends[0])
		var ids, evidence []string
		for _, a := range steps {
			if len(ids) == 0 || ids[len(ids)-1] != a.node {
				ids = append(ids, a.node)
			}
			for _, w := range a.evidence {
				evidence = append(evidence, w.To)
			}
		}
		e.add(&check, n, model.Finding{
			ID: r.ID + ":" + hash(m.subject), RuleID: r.ID, Severity: r.Severity, Title: r.Title,
			Description: e.describe(r, m), Path: ids, Evidence: evidence, Category: "attack-path",
			Fix: r.Fix, Controls: r.Controls, Conditional: m.sure == conditional,
		})
	}
	if len(unknown) > 0 {
		e.warn("%s could not be judged for %s: %s not known", r.ID, names(unknown), be(missing))
	}
	if p.steps < 0 {
		e.warn("%s was not finished: the evaluation reached its limit of %d steps", r.ID, maxSteps)
		check.Unknown++
	}
	for _, n := range e.g.NodesOfType(split(r).subject...) {
		if !isStub(n) {
			check.Passed++
		}
	}
	check.Passed = max(0, check.Passed-check.Failed-check.Unknown)
	e.checks = append(e.checks, check)
}

func be(missing string) string {
	if missing == "vulnerabilities" {
		return "its vulnerabilities are"
	}
	return missing + " is"
}

// trace returns the way to an arrival, from the start.
func trace(end *arrival) []*arrival {
	var out []*arrival
	for a := end; a != nil; a = a.parent {
		out = append(out, a)
	}
	slices.Reverse(out)
	return out
}

func missingOn(end *arrival) string {
	for _, a := range trace(end) {
		if a.missing != "" {
			return a.missing
		}
	}
	return "a property on the way"
}

var verbs = map[model.EdgeType]string{
	model.EdgeExposes: "is reachable from the internet", model.EdgeRoutesTo: "sends traffic to",
	model.EdgeRunsAs: "runs as", model.EdgeCanAssume: "can become", model.EdgeCanRead: "can read",
	model.EdgeCanWrite: "can change", model.EdgeControls: "controls", model.EdgeRunsOn: "runs on",
	model.EdgeCanEscape: "can take over", model.EdgeContains: "contains", model.EdgeUsesImage: "uses the image",
	model.EdgeBuiltFrom: "is built from", model.EdgeHoldsData: "holds", model.EdgeHasCVE: "has",
	model.EdgeHasSecret: "holds the secret", model.EdgeHasIssue: "has the issue", model.EdgeMounts: "mounts",
	model.EdgeHasKey: "has the key", model.EdgeOpensSecret: "is a key of", model.EdgeUsesKey: "is encrypted with",
}

// describe tells a path as sentences: how the subject is reached, what is weak
// on the way, where it leads, and why that matters.
func (e *evaluator) describe(r *rules.PathRule, m match) string {
	var moves, weak []string
	previous := ""
	for _, a := range trace(m.ends[0]) {
		name := e.g.Label(a.node)
		switch {
		case previous == "" || previous == a.node:
		case previous == model.InternetID:
			moves = append(moves, name+" is reachable from the internet"+e.unsureExposure(a.by))
		case len(moves) == 0:
			moves = append(moves, fmt.Sprintf("%s %s %s", e.g.Label(previous), verbs[a.by.typ], name))
		default:
			moves = append(moves, fmt.Sprintf("%s %s", verbs[a.by.typ], name))
		}
		if previous != a.node {
			for _, w := range a.evidence {
				weak = append(weak, name+" "+e.tellWeakness(w))
			}
		}
		previous = a.node
	}
	var text strings.Builder
	switch len(moves) {
	case 0:
	case 1:
		text.WriteString(moves[0] + ". ")
	default:
		text.WriteString(moves[0] + " and " + strings.Join(moves[1:], ", which ") + ". ")
	}
	if len(weak) > 0 {
		text.WriteString(and(weak) + ". ")
	}
	if len(m.ends) > 1 {
		text.WriteString(e.targets(m) + " ")
	}
	if m.sure == conditional {
		text.WriteString("A condition in a policy on the way has to be met. ")
	}
	text.WriteString(r.Why)
	return strings.TrimSpace(text.String())
}

func (e *evaluator) unsureExposure(by link) string {
	for _, edge := range e.g.Out(by.from, by.typ) {
		if edge.To == by.to && model.String(edge.Properties, model.PropScope) == model.ScopeNetwork {
			return " unless something in front of it blocks that"
		}
	}
	return ""
}

func (e *evaluator) tellWeakness(w model.Edge) string {
	to, _ := e.g.Node(w.To)
	text := verbs[w.Type] + " " + nameOf(to, to.ID)
	severity, _ := rules.Properties(w.Properties, to.Properties)(model.PropSeverity).(string)
	pkg := model.String(w.Properties, model.PropPackage)
	switch {
	case severity != "" && pkg != "":
		return fmt.Sprintf("%s (%s in %s)", text, severity, pkg)
	case severity != "":
		return fmt.Sprintf("%s (%s)", text, severity)
	}
	return text
}

// targets counts where the paths of one subject end.
func (e *evaluator) targets(m match) string {
	byType := map[model.NodeType][]string{}
	for _, end := range m.ends {
		n, _ := e.g.Node(end.node)
		byType[n.Type] = append(byType[n.Type], nameOf(n, n.ID))
	}
	var parts []string
	for _, t := range slices.Sorted(maps.Keys(byType)) {
		all := byType[t]
		slices.Sort(all)
		parts = append(parts, fmt.Sprintf("%d %s (%s)", len(all), typeName(t, len(all)), names(all)))
	}
	return fmt.Sprintf("In all, %s leads to %s.", e.g.Label(m.subject), and(parts))
}

// Cut is one change that ends several path findings.
type Cut struct {
	From      string         `json:"from"`
	To        string         `json:"to"`
	Type      model.EdgeType `json:"type"`
	FromLabel string         `json:"from_label"`
	ToLabel   string         `json:"to_label"`
	Findings  []string       `json:"findings"` // ids of the findings that go away
}

const (
	cutCandidates = 10
	maxCuts       = 5
)

// cuts looks for the edges whose removal ends the most path findings. Each
// candidate is tried: the rules run again without it, so the count is what would
// happen and not how many paths share the edge.
func (e *evaluator) cuts(p *paths) []Cut {
	open := map[string]bool{}
	for _, f := range e.findings {
		if f.Accepted == "" {
			open[f.ID] = true
		}
	}
	uses := map[link][]ruleMatch{}
	for _, m := range e.matches {
		if m.sure == unsettled || !open[m.rule.ID+":"+hash(m.subject)] {
			continue
		}
		on := map[link]bool{}
		for _, a := range trace(m.ends[0]) {
			if a.by != (link{}) {
				on[a.by] = true
			}
			for _, w := range a.evidence {
				on[link{w.From, w.To, w.Type}] = true
			}
		}
		for l := range on {
			uses[l] = append(uses[l], m)
		}
	}
	candidates := slices.SortedFunc(maps.Keys(uses), func(a, b link) int {
		return cmp.Or(cmp.Compare(len(uses[b]), len(uses[a])), cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to), cmp.Compare(a.typ, b.typ))
	})
	var out []Cut
	for _, l := range candidates[:min(cutCandidates, len(candidates))] {
		p.skip = l
		c := Cut{From: l.from, To: l.to, Type: l.typ, FromLabel: e.g.Label(l.from), ToLabel: e.g.Label(l.to)}
		subjects := map[*rules.PathRule]map[string]bool{}
		for _, u := range uses[l] {
			if subjects[u.rule] == nil {
				subjects[u.rule] = map[string]bool{}
			}
			subjects[u.rule][u.subject] = true
		}
		for r, only := range subjects {
			for _, m := range p.matches(r, only) {
				if m.sure != unsettled {
					delete(only, m.subject)
				}
			}
			for subject := range only {
				c.Findings = append(c.Findings, r.ID+":"+hash(subject))
			}
		}
		if p.steps < 0 {
			break // what was tried so far is still true
		}
		if len(c.Findings) > 0 {
			slices.Sort(c.Findings)
			out = append(out, c)
		}
	}
	p.skip = link{}
	slices.SortStableFunc(out, func(a, b Cut) int { return cmp.Compare(len(b.Findings), len(a.Findings)) })
	return out[:min(maxCuts, len(out))]
}

func (p *paths) isAccount(id string) bool {
	n, _ := p.g.Node(id)
	return n.Type == model.NodeAccount
}
