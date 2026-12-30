// Package server serves the dashboard and its read-only API.
package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

// Store is what the API reads.
type Store interface {
	LatestScans(ctx context.Context, workspace string) ([]model.Scan, error)
	LatestEvaluation(ctx context.Context, workspace string) (*graph.Evaluation, error)
	Alerts(ctx context.Context, workspace string, limit int) ([]model.EnrichedAlert, error)
}

const (
	defaultAlerts = 100
	maxAlerts     = 1000
)

type server struct {
	store      Store
	page       []byte
	csp        string
	allowHosts []string
}

// New returns the handler. A request is served only when its Host header names
// loopback or one of allowHosts, which stops a web page elsewhere from reading
// the findings by pointing its own name at this machine.
func New(store Store, page []byte, allowHosts []string) (http.Handler, error) {
	script, err := inlineHash(page, "script")
	if err != nil {
		return nil, err
	}
	style, err := inlineHash(page, "style")
	if err != nil {
		return nil, err
	}
	s := &server{
		store:      store,
		page:       page,
		allowHosts: allowHosts,
		csp: "default-src 'none'; script-src " + script + "; style-src " + style +
			"; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /api/graph", s.graph)
	mux.HandleFunc("GET /api/findings", s.findings)
	mux.HandleFunc("GET /api/alerts", s.alerts)
	return s.guard(mux), nil
}

// Serve runs until ctx is done.
func Serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    1 << 16,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func inlineHash(page []byte, tag string) (string, error) {
	_, rest, found := bytes.Cut(page, []byte("<"+tag+">"))
	body, _, closed := bytes.Cut(rest, []byte("</"+tag+">"))
	if !found || !closed {
		return "", fmt.Errorf("dashboard page has no <%s> block", tag)
	}
	sum := sha256.Sum256(body)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'", nil
}

func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", s.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !s.hostAllowed(r.Host) {
			http.Error(w, "host not allowed; start kestrel serve with --allow-host to add it", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) hostAllowed(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return slices.ContainsFunc(s.allowHosts, func(allowed string) bool { return strings.EqualFold(allowed, host) })
}

func (s *server) index(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.page)
}

type scanInfo struct {
	TakenAt  *time.Time `json:"taken_at"`
	Complete bool       `json:"complete"`
	Warnings []string   `json:"warnings"`
}

type graphResponse struct {
	scanInfo
	Containers int            `json:"containers"`
	Nodes      []model.Node   `json:"nodes"`
	Edges      []model.Edge   `json:"edges"`
	OtherCVEs  map[string]int `json:"other_cves"`
}

type findingsResponse struct {
	scanInfo
	Findings []model.Finding `json:"findings"`
}

// latest returns an empty evaluation and no time when nothing has been scanned.
func (s *server) latest(ctx context.Context) (*graph.Evaluation, scanInfo, error) {
	e, err := s.store.LatestEvaluation(ctx, graph.DefaultWorkspace)
	if err != nil {
		return nil, scanInfo{}, err
	}
	if e == nil {
		return &graph.Evaluation{}, scanInfo{Warnings: []string{}}, nil
	}
	return e, scanInfo{TakenAt: &e.TakenAt, Complete: e.Complete, Warnings: orEmpty(e.Warnings)}, nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *server) graph(w http.ResponseWriter, r *http.Request) {
	e, info, err := s.latest(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	scans, err := s.store.LatestScans(r.Context(), graph.DefaultWorkspace)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, pathGraph(graph.Assemble(scans), e.Findings, info))
}

// pathGraph keeps the nodes that are on a finding's path, so that an image with
// thousands of vulnerabilities still draws, and counts the ones left out.
func pathGraph(g *graph.Graph, findings []model.Finding, info scanInfo) graphResponse {
	onPath := map[string]bool{}
	for _, f := range findings {
		for _, id := range f.Path {
			onPath[id] = true
		}
	}
	out := graphResponse{scanInfo: info, Nodes: []model.Node{}, Edges: []model.Edge{}, OtherCVEs: map[string]int{}}
	for _, n := range g.Nodes() {
		if n.Type == model.NodeContainer {
			out.Containers++
		}
		if onPath[n.ID] {
			out.Nodes = append(out.Nodes, n)
		}
	}
	slices.SortFunc(out.Nodes, func(a, b model.Node) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Label, b.Label), cmp.Compare(a.ID, b.ID))
	})

	seen := map[[2]string]bool{}
	for _, e := range g.Edges() {
		key := [2]string{e.From, e.To}
		if seen[key] {
			continue
		}
		seen[key] = true
		switch {
		case onPath[e.From] && onPath[e.To]:
			out.Edges = append(out.Edges, e)
		case e.Type == model.EdgeHasCVE && onPath[e.From]:
			out.OtherCVEs[e.From]++
		}
	}
	return out
}

func (s *server) findings(w http.ResponseWriter, r *http.Request) {
	e, info, err := s.latest(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, findingsResponse{scanInfo: info, Findings: orEmpty(e.Findings)})
}

func (s *server) alerts(w http.ResponseWriter, r *http.Request) {
	limit := defaultAlerts
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			http.Error(w, "limit must be a positive number", http.StatusBadRequest)
			return
		}
		limit = min(n, maxAlerts)
	}
	alerts, err := s.store.Alerts(r.Context(), graph.DefaultWorkspace, limit)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string][]model.EnrichedAlert{"alerts": orEmpty(alerts)})
}

func fail(w http.ResponseWriter, err error) {
	log.Printf("api: %v", err)
	http.Error(w, "cannot read the database", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	data, err := json.Marshal(v)
	if err == nil {
		_, err = w.Write(bytes.Map(printable, data))
	}
	if err != nil {
		log.Printf("api: %v", err)
	}
}

// printable replaces characters that reorder or hide text on a page. In
// encoded JSON they can only be inside strings.
func printable(r rune) rune {
	if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
		return '?'
	}
	return r
}
