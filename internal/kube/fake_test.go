package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	testCluster = "11111111-2222-3333-4444-555555555555"
	testToken   = "fake-" + "token-not-a-secret"
)

type m = map[string]any

// api is a stand-in for an API server: the objects of each operation, and the
// requests it was sent.
type api struct {
	t       *testing.T
	mu      sync.Mutex
	objects map[string][]any
	extra   map[string]func(w http.ResponseWriter, r *http.Request) bool
	seen    []*http.Request
	url     string
}

func newAPI(t *testing.T, objects map[string][]any) *api {
	a := &api{t: t, objects: objects, extra: map[string]func(http.ResponseWriter, *http.Request) bool{}}
	if a.objects == nil {
		a.objects = map[string][]any{}
	}
	if a.objects["namespaces"] == nil {
		a.objects["namespaces"] = []any{obj("kube-system", "", m{"uid": testCluster})}
	}
	server := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(server.Close)
	a.url = server.URL
	return a
}

func (a *api) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.seen = append(a.seen, r.Clone(context.Background()))
	a.mu.Unlock()
	for _, o := range operations {
		if o.path() != r.URL.Path {
			continue
		}
		if f := a.extra[o.name]; f != nil && f(w, r) {
			return
		}
		switch o.name {
		case "version":
			json.NewEncoder(w).Encode(m{"gitVersion": "v1.33.1"})
		case "issuer":
			json.NewEncoder(w).Encode(m{"issuer": "https://oidc.example.com/id/ABC"})
		default:
			items := a.objects[o.name]
			if items == nil {
				items = []any{}
			}
			kind, version := "List", "v1"
			if o.metadata {
				kind, version = "PartialObjectMetadataList", "meta.k8s.io/v1"
			}
			json.NewEncoder(w).Encode(m{"kind": kind, "apiVersion": version, "metadata": m{}, "items": items})
		}
		return
	}
	a.t.Errorf("a path that is no operation was asked: %s", r.URL.Path)
	w.WriteHeader(http.StatusNotFound)
}

func (a *api) fail(name string, status int) {
	a.extra[name] = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(m{"kind": "Status", "reason": http.StatusText(status), "message": "no"})
		return true
	}
}

func (a *api) paths() map[string]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]int{}
	for _, r := range a.seen {
		out[r.URL.Path]++
	}
	return out
}

func obj(name, namespace string, meta m) m {
	out := m{"name": name}
	if namespace != "" {
		out["namespace"] = namespace
	}
	for k, v := range meta {
		out[k] = v
	}
	return m{"metadata": out}
}

func with(o m, fields m) m {
	for k, v := range fields {
		o[k] = v
	}
	return o
}

// writeFile puts a file in a fresh directory and returns its path.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// config is a kubeconfig with one context.
func config(cluster, user string) string {
	return `apiVersion: v1
kind: Config
current-context: test
clusters:
- name: c
  cluster:
    ` + strings.ReplaceAll(cluster, "\n", "\n    ") + `
users:
- name: u
  user:
    ` + strings.ReplaceAll(user, "\n", "\n    ") + `
contexts:
- name: test
  context: {cluster: c, user: u}
`
}

// options signs in with a token against a stand-in, with nothing of this
// machine in reach.
func options(t *testing.T, endpoint, server string) Options {
	t.Helper()
	return Options{
		Kubeconfig: writeFile(t, "config", config("server: "+server, "token: "+testToken)),
		Endpoint:   endpoint,
		Home:       t.TempDir(),
		Getenv:     func(string) string { return "" },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Error("a program was run")
			return nil, os.ErrNotExist
		},
	}
}

func scan(t *testing.T, a *api, change ...func(*Options)) *model.Scan {
	t.Helper()
	o := options(t, a.url, "https://API.example.com:6443")
	for _, f := range change {
		f(&o)
	}
	c, err := New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func nodeByID(s *model.Scan, id string) (model.Node, bool) {
	for _, n := range s.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return model.Node{}, false
}

func mustNode(t *testing.T, s *model.Scan, id string) model.Node {
	t.Helper()
	n, ok := nodeByID(s, id)
	if !ok {
		var ids []string
		for _, n := range s.Nodes {
			ids = append(ids, n.ID)
		}
		t.Fatalf("no node %s among %s", id, strings.Join(ids, "\n"))
	}
	return n
}

func edges(s *model.Scan, from string, kind model.EdgeType) []model.Edge {
	var out []model.Edge
	for _, e := range s.Edges {
		if e.From == from && e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

func targets(s *model.Scan, from string, kind model.EdgeType) string {
	var out []string
	for _, e := range edges(s, from, kind) {
		out = append(out, short(e.To))
	}
	return strings.Join(sortedStrings(out), " ")
}

// short drops the type, the kind and the cluster from an id.
func short(id string) string { return strings.Replace(id, ":kubernetes:"+testCluster+"/", ":", 1) }

func id(kind model.NodeType, rest string) string {
	return model.ResourceID(kind, model.SourceKubernetes, testCluster+"/"+rest)
}

func itoa(i int) string { return strconv.Itoa(i) }

func sortedStrings(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

type (
	httpWriter  = http.ResponseWriter
	httpRequest = http.Request
)
