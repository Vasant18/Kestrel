package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/compliance"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	defaultLimit = 100
	maxLimit     = 1000

	staleAfter = 7 * 24 * time.Hour
	maxShown   = 50  // warnings and the like on the overview
	maxGraph   = 300 // nodes in one drawing
)

type page struct{ limit, offset int }

// pageOf reads limit and offset, or answers 400.
func pageOf(w http.ResponseWriter, r *http.Request) (page, bool) {
	p := page{limit: defaultLimit}
	q := r.URL.Query()
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			http.Error(w, "limit must be a positive number", http.StatusBadRequest)
			return p, false
		}
		p.limit = min(n, maxLimit)
	}
	if raw := q.Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			http.Error(w, "offset must be a number, 0 or more", http.StatusBadRequest)
			return p, false
		}
		p.offset = n
	}
	return p, true
}

func cut[T any](all []T, p page) []T {
	from := min(p.offset, len(all))
	to := min(from+p.limit, len(all))
	return orEmpty(all[from:to])
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// head opens every answer about an evaluation.
type head struct {
	Workspace string     `json:"workspace"`
	TakenAt   *time.Time `json:"taken_at"` // null: nothing has been evaluated
	Complete  bool       `json:"complete"`
	Warnings  []string   `json:"warnings"`
	// Problems are the warnings that say the result is older than what was sent
	// to the hub.
	Problems []string `json:"problems,omitempty"`
	// Evaluating and Stale are of a hub: a push waits to be judged, or the last
	// judging failed and the findings are older than what was pushed.
	Evaluating bool `json:"evaluating,omitempty"`
	Stale      bool `json:"stale,omitempty"`
}

const unfinished = "Judging this workspace did not finish the last time, and the hub does not try again by itself. " +
	"What is shown is older than what was sent. The next push tries again; the hub's log says more."

// head says how far an answer can be trusted now, which is not only what was so
// when the evaluation was made.
func (s *server) head(ctx context.Context, sc scope, st state) (head, error) {
	h := head{Workspace: sc.workspace, Warnings: []string{}}
	if st.scanned {
		h.TakenAt, h.Complete, h.Warnings = &st.e.TakenAt, st.e.Complete, orEmpty(st.e.Warnings)
		var old bool
		h.Warnings, old = graph.WithAge(h.Warnings, st.e.Sources, s.now())
		h.Complete = h.Complete && !old
	}
	problems, err := s.problems(ctx, sc.workspace)
	if err != nil {
		return head{}, err
	}
	if s.o.Hub != nil {
		h.Evaluating, h.Stale = s.o.Hub.Status(sc.workspace)
		h.Complete = h.Complete && !h.Stale
		if s.o.Hub.Unfinished(sc.workspace) {
			problems = append(problems, unfinished)
		}
	}
	if len(problems) > 0 {
		h.Problems, h.Complete = problems, false
		h.Warnings = append(slices.Clone(problems), h.Warnings...)
	}
	return h, nil
}

// problems says which pushes did not get through.
func (s *server) problems(ctx context.Context, workspace string) ([]string, error) {
	failures, err := s.o.Store.PushFailures(ctx, workspace)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range failures {
		what, so := "a scan", "What is shown is older than what was sent."
		if f.Kind == graph.PushAlerts {
			what, so = "alerts", "Alerts may be missing."
		}
		out = append(out, fmt.Sprintf("%s: the last push of %s did not get through (%s): %s. %s",
			f.Source, what, f.At.UTC().Format("2006-01-02 15:04 UTC"), f.Reason, so))
	}
	return out, nil
}

// begin reads the newest evaluation, or answers 500.
func (s *server) begin(w http.ResponseWriter, r *http.Request, sc scope) (state, head, bool) {
	st, err := s.latest(r.Context(), sc.workspace)
	if err != nil {
		fail(w, err)
		return state{}, head{}, false
	}
	h, err := s.head(r.Context(), sc, st)
	if err != nil {
		fail(w, err)
		return state{}, head{}, false
	}
	return st, h, true
}

// brief is a node as it is named beside something else.
type brief struct {
	Label string         `json:"label"`
	Type  model.NodeType `json:"type"`
}

// named names every node that the findings mention.
func named(v *view, findings []model.Finding) map[string]brief {
	out := map[string]brief{}
	for _, f := range findings {
		for _, ids := range [][]string{f.Path, f.Evidence, {f.Resource}} {
			for _, id := range ids {
				if id != "" {
					out[id] = brief{v.label(id), v.byID[id].Type}
				}
			}
		}
	}
	return out
}

func open(findings []model.Finding) []model.Finding {
	return slices.DeleteFunc(slices.Clone(findings), func(f model.Finding) bool { return f.Accepted != "" })
}

type summary struct {
	ID        string    `json:"id"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Resource  string    `json:"resource_label,omitempty"`
	Category  string    `json:"category,omitempty"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	New       bool      `json:"new,omitempty"` // first seen by this evaluation
}

func summarize(v *view, f model.Finding, at time.Time) summary {
	label := f.ResourceLabel
	for i := len(f.Path) - 1; label == "" && i >= 0; i-- {
		if n := v.byID[f.Path[i]]; n.Type != model.NodeCVE && n.Type != model.NodeInternet {
			label = v.label(f.Path[i])
		}
	}
	return summary{f.ID, f.Severity, f.Title, label, f.Category, f.FirstSeen, f.FirstSeen.Equal(at)}
}

type cutView struct {
	From      string         `json:"from"`
	To        string         `json:"to"`
	Type      model.EdgeType `json:"type"`
	FromLabel string         `json:"from_label"`
	ToLabel   string         `json:"to_label"`
	Findings  []string       `json:"findings"`
}

type unjudged struct {
	Rule    string `json:"rule_id"`
	Unknown int    `json:"unknown"`
}

type overviewResponse struct {
	head
	Containers    int            `json:"containers"`
	Sources       int            `json:"sources"`
	Open          map[string]int `json:"open"` // by severity
	OpenTotal     int            `json:"open_total"`
	AcceptedTotal int            `json:"accepted_total"`
	Gaps          struct {
		Warnings   int        `json:"warnings_total"`
		Unjudged   []unjudged `json:"unjudged_rules"`
		Rules      int        `json:"unjudged_total"`
		Incomplete []string   `json:"incomplete_sources"`
		Old        []string   `json:"old_sources"` // not scanned for 7 days
	} `json:"gaps"`
	Cuts          []cutView `json:"cuts"`
	Newest        []summary `json:"newest"`
	Resolved      []summary `json:"resolved"`
	ResolvedTotal int       `json:"resolved_total"`
}

func (s *server) overview(w http.ResponseWriter, r *http.Request, sc scope) {
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	out := overviewResponse{head: h, Containers: v.containers, Sources: len(v.scans),
		Open: map[string]int{}, Cuts: []cutView{}, Newest: []summary{}, Resolved: []summary{}}
	for _, severity := range []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		out.Open[severity] = 0
	}
	current := open(st.e.Findings)
	out.OpenTotal, out.AcceptedTotal = len(current), len(st.e.Findings)-len(current)
	for _, f := range current {
		out.Open[f.Severity]++
	}

	out.Gaps.Warnings = len(out.Warnings)
	out.Warnings = out.Warnings[:min(maxShown, len(out.Warnings))]
	out.Gaps.Unjudged, out.Gaps.Incomplete, out.Gaps.Old = []unjudged{}, []string{}, []string{}
	for _, c := range st.e.Checks {
		if c.Unknown > 0 {
			out.Gaps.Unjudged = append(out.Gaps.Unjudged, unjudged{c.RuleID, c.Unknown})
		}
	}
	out.Gaps.Rules = len(out.Gaps.Unjudged)
	out.Gaps.Unjudged = out.Gaps.Unjudged[:min(maxShown, out.Gaps.Rules)]
	for _, scan := range v.scans {
		name := scan.source.Kind + " " + cmp.Or(scan.source.Label, scan.source.ID)
		if !scan.complete {
			out.Gaps.Incomplete = append(out.Gaps.Incomplete, name)
		}
		if s.now().Sub(scan.takenAt) > staleAfter {
			out.Gaps.Old = append(out.Gaps.Old, name)
		}
	}

	for _, c := range st.e.Cuts {
		out.Cuts = append(out.Cuts, cutView{c.From, c.To, c.Type, v.label(c.From), v.label(c.To), orEmpty(c.Findings)})
	}
	slices.SortStableFunc(current, func(a, b model.Finding) int {
		return cmp.Or(b.FirstSeen.Compare(a.FirstSeen), cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)))
	})
	for _, f := range current[:min(8, len(current))] {
		out.Newest = append(out.Newest, summarize(v, f, st.e.TakenAt))
	}
	out.ResolvedTotal = len(st.e.Resolved)
	for _, f := range st.e.Resolved[:min(8, len(st.e.Resolved))] {
		row := summarize(v, f, st.e.TakenAt)
		row.New = false
		out.Resolved = append(out.Resolved, row)
	}
	writeJSON(w, out)
}

type facets struct {
	Categories []string `json:"categories"`
	Sources    []string `json:"sources"`
}

type findingsResponse struct {
	head
	Findings      []model.Finding  `json:"findings"`
	Total         int              `json:"total"`
	Limit         int              `json:"limit"`
	Offset        int              `json:"offset"`
	OpenTotal     int              `json:"open_total"`
	AcceptedTotal int              `json:"accepted_total"`
	Facets        facets           `json:"facets"`
	Nodes         map[string]brief `json:"nodes"`
}

func distinct(set map[string]bool) []string { return orEmpty(slices.Sorted(maps.Keys(set))) }

func contains(q string, texts ...string) bool {
	return q == "" || slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(strings.ToLower(s), q) })
}

func (s *server) findings(w http.ResponseWriter, r *http.Request, sc scope) {
	p, ok := pageOf(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	wanted := cmp.Or(q.Get("state"), "open")
	if wanted != "open" && wanted != "accepted" && wanted != "all" {
		http.Error(w, "state is open, accepted or all", http.StatusBadRequest)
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
	out := findingsResponse{head: h, Limit: p.limit, Offset: p.offset}
	categories, sources := map[string]bool{}, map[string]bool{}
	text := strings.ToLower(q.Get("q"))
	var matched []model.Finding
	for _, f := range st.e.Findings {
		if f.Accepted == "" {
			out.OpenTotal++
		} else {
			out.AcceptedTotal++
		}
		if f.Category != "" {
			categories[f.Category] = true
		}
		if f.Source != "" {
			sources[f.Source] = true
		}
		switch {
		case wanted == "open" && f.Accepted != "", wanted == "accepted" && f.Accepted == "":
		case q.Get("severity") != "" && f.Severity != q.Get("severity"):
		case q.Get("category") != "" && f.Category != q.Get("category"):
		case q.Get("source") != "" && f.Source != q.Get("source"):
		// An attack path goes somewhere; a finding about one resource does not.
		case q.Get("paths") == "1" && len(f.Path) < 2:
		case !contains(text, f.ID, f.RuleID, f.Title, f.Description, f.ResourceLabel, f.Resource):
		default:
			matched = append(matched, f)
		}
	}
	out.Total = len(matched)
	out.Findings = cut(matched, p)
	out.Nodes = named(v, out.Findings)
	out.Facets = facets{distinct(categories), distinct(sources)}
	writeJSON(w, out)
}

// find returns the finding with an id among those of one evaluation.
func find(findings []model.Finding, id string) (model.Finding, bool) {
	i := slices.IndexFunc(findings, func(f model.Finding) bool { return f.ID == id || strings.Map(printable, f.ID) == id })
	if i < 0 {
		return model.Finding{}, false
	}
	return findings[i], true
}

func (s *server) finding(w http.ResponseWriter, r *http.Request, sc scope) {
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	f, found := find(st.e.Findings, r.URL.Query().Get("id"))
	if !found {
		http.Error(w, "there is no such finding", http.StatusNotFound)
		return
	}
	v, err := s.graphOf(r.Context(), sc.workspace, st)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, struct {
		head
		Finding model.Finding    `json:"finding"`
		Nodes   map[string]brief `json:"nodes"`
	}{h, f, named(v, []model.Finding{f})})
}

type complianceResponse struct {
	head
	Frameworks []compliance.Framework `json:"frameworks"`
	Report     *compliance.Report     `json:"report"`
}

func (s *server) compliance(w http.ResponseWriter, r *http.Request, sc scope) {
	st, h, ok := s.begin(w, r, sc)
	if !ok {
		return
	}
	out := complianceResponse{head: h, Frameworks: orEmpty(compliance.Frameworks())}
	if framework := r.URL.Query().Get("framework"); framework != "" {
		if !slices.ContainsFunc(out.Frameworks, func(f compliance.Framework) bool { return f.ID == framework }) {
			http.Error(w, "there is no such framework", http.StatusNotFound)
			return
		}
		if s.o.Rules == nil {
			http.Error(w, "the server was started without rules, so it cannot report", http.StatusServiceUnavailable)
			return
		}
		report, err := compliance.Judge(framework, s.o.Rules, st.e.Checks, st.e.TakenAt, h.Complete)
		if err != nil {
			fail(w, err)
			return
		}
		out.Report = report
	}
	writeJSON(w, out)
}

func (s *server) alerts(w http.ResponseWriter, r *http.Request, sc scope) {
	p, ok := pageOf(w, r)
	if !ok {
		return
	}
	page, total, err := s.o.Store.AlertsPage(r.Context(), sc.workspace, p.limit, p.offset)
	if err != nil {
		fail(w, err)
		return
	}
	problems, err := s.problems(r.Context(), sc.workspace)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, struct {
		Alerts   []model.EnrichedAlert `json:"alerts"`
		Total    int                   `json:"total"`
		Limit    int                   `json:"limit"`
		Offset   int                   `json:"offset"`
		Problems []string              `json:"problems,omitempty"`
	}{orEmpty(page), total, p.limit, p.offset, problems})
}

type sourceRow struct {
	Key      string    `json:"key"`
	Kind     string    `json:"kind"`
	Label    string    `json:"label"`
	TakenAt  time.Time `json:"taken_at"`
	Age      int64     `json:"age_seconds"`
	Old      bool      `json:"old"`
	Complete bool      `json:"complete"`
	Warnings []string  `json:"warnings"`
	Nodes    int       `json:"nodes"`
}

func (s *server) sources(w http.ResponseWriter, r *http.Request, sc scope) {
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
	rows := make([]sourceRow, 0, len(v.scans))
	for _, scan := range v.scans {
		age := max(s.now().Sub(scan.takenAt), 0)
		rows = append(rows, sourceRow{
			Key: scan.source.Key(), Kind: scan.source.Kind, Label: cmp.Or(scan.source.Label, scan.source.ID),
			TakenAt: scan.takenAt, Age: int64(age.Seconds()), Old: age > staleAfter,
			Complete: scan.complete, Warnings: orEmpty(scan.warnings), Nodes: scan.nodes,
		})
	}
	writeJSON(w, struct {
		head
		Rows   []sourceRow `json:"sources"`
		Total  int         `json:"total"`
		Limit  int         `json:"limit"`
		Offset int         `json:"offset"`
	}{h, cut(rows, p), len(rows), p.limit, p.offset})
}
