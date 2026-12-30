package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/web"
)

type fakeStore struct {
	scans      []model.Scan
	evaluation *graph.Evaluation
	limit      int
}

func (f *fakeStore) LatestScans(context.Context, string) ([]model.Scan, error) { return f.scans, nil }

func (f *fakeStore) LatestEvaluation(context.Context, string) (*graph.Evaluation, error) {
	return f.evaluation, nil
}

func (f *fakeStore) Alerts(_ context.Context, _ string, limit int) ([]model.EnrichedAlert, error) {
	f.limit = limit
	return nil, nil
}

func request(t *testing.T, store Store, method, target, host string, allow ...string) *httptest.ResponseRecorder {
	t.Helper()
	handler, err := New(store, web.Index, allow)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestForeignHostIsRefused(t *testing.T) {
	for host, want := range map[string]int{
		"localhost:8080":            200,
		"127.0.0.1:8080":            200,
		"127.0.0.1":                 200,
		"[::1]:8080":                200,
		"[::1]":                     200,
		"dash.internal:8080":        200,
		"evil.example:8080":         403,
		"localhost.evil.example":    403,
		"127.0.0.1.evil.example:80": 403,
		"192.168.1.10:8080":         403,
		"0.0.0.0:8080":              403,
		"":                          403,
	} {
		for _, path := range []string{"/", "/api/graph", "/api/findings", "/api/alerts"} {
			if got := request(t, &fakeStore{}, http.MethodGet, path, host, "dash.internal").Code; got != want {
				t.Errorf("GET %s with Host %q = %d, want %d", path, host, got, want)
			}
		}
	}
}

func TestOnlyReadMethods(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
		for _, path := range []string{"/", "/api/graph", "/api/alerts"} {
			if got := request(t, &fakeStore{}, method, path, "localhost").Code; got != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 405", method, path, got)
			}
		}
	}
}

func TestPageHeadersAndContent(t *testing.T) {
	w := request(t, &fakeStore{}, http.MethodGet, "/", "localhost")
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'sha256-", "style-src 'sha256-", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-") {
		t.Errorf("CSP allows unsafe sources: %q", csp)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	page := string(web.Index)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", " style=", "https://"} {
		if strings.Contains(page, banned) {
			t.Errorf("dashboard page contains %q", banned)
		}
	}
	if got := request(t, &fakeStore{}, http.MethodGet, "/nothing", "localhost").Code; got != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", got)
	}
}

func TestGraphKeepsPathNodesAndCountsOtherCVEs(t *testing.T) {
	container := model.ContainerNodeID("abc")
	store := &fakeStore{scans: []model.Scan{{
		Source: model.Source{Kind: model.SourceDocker, ID: "h"},
		Nodes: []model.Node{
			{ID: model.InternetID, Type: model.NodeInternet},
			{ID: container, Type: model.NodeContainer},
			{ID: model.ContainerNodeID("clean"), Type: model.NodeContainer},
			{ID: model.CVENodeID("CVE-1"), Type: model.NodeCVE},
			{ID: model.CVENodeID("CVE-2"), Type: model.NodeCVE},
		},
		Edges: []model.Edge{
			{From: model.InternetID, To: container, Type: model.EdgeExposes},
			{From: container, To: model.CVENodeID("CVE-1"), Type: model.EdgeHasCVE},
			{From: container, To: model.CVENodeID("CVE-2"), Type: model.EdgeHasCVE},
			{From: container, To: model.CVENodeID("CVE-2"), Type: model.EdgeHasCVE},
		},
	}}, evaluation: &graph.Evaluation{
		TakenAt:  time.Unix(1000, 0).UTC(),
		Findings: []model.Finding{{ID: "f", Path: []string{model.InternetID, container, model.CVENodeID("CVE-1")}}},
	}}

	var got graphResponse
	if err := json.Unmarshal(request(t, store, http.MethodGet, "/api/graph", "localhost").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Nodes) != 3 || len(got.Edges) != 2 || got.Containers != 2 || got.OtherCVEs[container] != 1 {
		t.Errorf("nodes=%d edges=%d containers=%d other=%d", len(got.Nodes), len(got.Edges), got.Containers, got.OtherCVEs[container])
	}
}

func TestEmptyDatabaseAndAlertLimit(t *testing.T) {
	body := request(t, &fakeStore{}, http.MethodGet, "/api/findings", "localhost").Body.String()
	if !strings.Contains(body, `"taken_at":null`) || !strings.Contains(body, `"findings":[]`) || !strings.Contains(body, `"complete":false`) {
		t.Errorf("empty findings = %s", body)
	}
	for query, want := range map[string]int{"": 100, "?limit=5": 5, "?limit=999999": 1000} {
		store := &fakeStore{}
		request(t, store, http.MethodGet, "/api/alerts"+query, "localhost")
		if store.limit != want {
			t.Errorf("limit for %q = %d, want %d", query, store.limit, want)
		}
	}
	for _, query := range []string{"?limit=0", "?limit=-1", "?limit=x"} {
		if got := request(t, &fakeStore{}, http.MethodGet, "/api/alerts"+query, "localhost").Code; got != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", query, got)
		}
	}
}

func TestHiddenCharactersDoNotReachThePage(t *testing.T) {
	const hidden = "\u202e\u200b\u009b\u007f"
	id := model.ContainerNodeID("n" + hidden)
	store := &fakeStore{scans: []model.Scan{{
		Source: model.Source{Kind: model.SourceDocker, ID: "h"},
		Nodes:  []model.Node{{ID: id, Type: model.NodeContainer, Label: "label" + hidden}},
	}}, evaluation: &graph.Evaluation{
		Warnings: []string{"warning" + hidden},
		Findings: []model.Finding{{RuleID: "TOXIC-001", Title: "title" + hidden, Path: []string{id}}},
	}}
	for _, path := range []string{"/api/graph", "/api/findings"} {
		body := request(t, store, http.MethodGet, path, "localhost").Body.String()
		if !json.Valid([]byte(body)) || strings.ContainsAny(body, hidden) {
			t.Errorf("GET %s = %q", path, body)
		}
	}
}
