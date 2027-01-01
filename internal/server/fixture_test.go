package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/web"
)

const testRules = `
posture_rules:
  - id: T-S3-001
    severity: HIGH
    category: storage
    title: "Bucket is open to anyone"
    resource: BUCKET
    where: [{property: public, is: true}]
    fix: "Block public access."
    controls: {cis-aws-5.0.0: ["2.1.4"]}
path_rules:
  - id: T-PATH-001
    severity: CRITICAL
    title: "Machine on the internet can read a bucket"
    why: "Who takes the machine takes the data."
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES], node: [MACHINE]}
      - {has: {edge: HAS_CVE, where: [{property: severity, at_least: CRITICAL}]}}
      - {edge: [RUNS_AS], node: [IDENTITY]}
      - {edge: [CAN_READ], node: [BUCKET]}
    fix: "Patch the machine and narrow the role."
`

const goodPassword = "correct horse battery"

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// ids are what one tenant's scan holds, so that the tests can ask for them.
type ids struct {
	source                                     model.Source
	machine, role, bucket, cve, pathID, flawID string
}

// tenantScan is an exposed, vulnerable machine whose role reads a public bucket.
// name is in every label and id, so a leak between workspaces shows.
func tenantScan(name, account string, at time.Time) (*model.Scan, ids) {
	id := ids{source: model.Source{Kind: model.SourceAWS, ID: account, Label: name + "-account"}}
	node := func(t model.NodeType, label string) string {
		return model.ResourceID(t, model.SourceAWS, account+"/"+label)
	}
	id.machine, id.role = node(model.NodeMachine, name+"-web"), node(model.NodeIdentity, name+"-role")
	id.bucket, id.cve = node(model.NodeBucket, name+"-bucket"), model.CVENodeID("CVE-2026-"+name)
	b := model.NewBuilder()
	b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	b.Add(model.Node{ID: id.machine, Type: model.NodeMachine, Label: name + "-web", Properties: map[string]any{model.PropExposed: true}})
	b.Add(model.Node{ID: id.role, Type: model.NodeIdentity, Label: name + "-role", Properties: map[string]any{model.PropIdentityKind: model.IdentityRole, model.PropAdmin: false}})
	b.Add(model.Node{ID: id.bucket, Type: model.NodeBucket, Label: name + "-bucket", Properties: map[string]any{model.PropPublic: true}})
	b.Add(model.Node{ID: id.cve, Type: model.NodeCVE, Label: "CVE-2026-" + name, Properties: map[string]any{model.PropSeverity: model.SeverityCritical}})
	b.Link(model.InternetID, model.EdgeExposes, id.machine, map[string]any{model.PropScope: model.ScopeInternet})
	b.Link(id.machine, model.EdgeHasCVE, id.cve, nil)
	b.Link(id.machine, model.EdgeRunsAs, id.role, nil)
	b.Link(id.role, model.EdgeCanRead, id.bucket, nil)
	return b.Scan(id.source, at, nil), id
}

type fixture struct {
	t        *testing.T
	store    *graph.Store
	hub      *hub.Hub
	clock    *clock
	set      *rules.Set
	handler  http.Handler
	options  Options
	hubJudge hub.Judge
	alpha    ids
	beta     ids
	tokens   map[string]string // by workspace
	sessions map[string]*http.Cookie
	csrf     map[string]string
}

func newFixture(t *testing.T, change ...func(*Options, *hub.Options)) *fixture {
	t.Helper()
	ctx := context.Background()
	set, err := rules.Parse([]byte(testRules))
	if err != nil {
		t.Fatal(err)
	}
	store, err := graph.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: store, set: set, clock: &clock{at: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)},
		tokens: map[string]string{}, sessions: map[string]*http.Cookie{}, csrf: map[string]string{}}
	o := Options{Store: store, Page: web.Index, Rules: set, Now: f.clock.now}
	ho := hub.Options{Store: store, Now: f.clock.now, Log: func(string, ...any) {},
		Judge: func(scans []model.Scan, at time.Time) *graph.Evaluation {
			_, e := graph.Judge(scans, set, at)
			return e
		}}
	for _, c := range change {
		c(&o, &ho)
	}
	f.hubJudge = ho.Judge
	h, err := hub.New(ho)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close(); store.Close() })
	f.hub = h
	o.Hub = h
	f.options = o
	if f.handler, err = New(o); err != nil {
		t.Fatal(err)
	}
	for name, role := range map[string]hub.Role{
		"admin": {Admin: true}, "va": {Workspaces: []string{"alpha"}}, "vb": {Workspaces: []string{"beta"}},
	} {
		if err := h.AddUser(ctx, name, goodPassword, role); err != nil {
			t.Fatal(err)
		}
	}
	var scans [2]*model.Scan
	scans[0], f.alpha = tenantScan("alpha", "111122223333", f.clock.now())
	scans[1], f.beta = tenantScan("beta", "999988887777", f.clock.now())
	for i, workspace := range []string{"alpha", "beta"} {
		source := scans[i].Source.Key()
		token, _, err := h.CreateToken(ctx, workspace, source, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[workspace] = token
		f.push("/api/ingest/scan", token, scans[i], http.StatusAccepted)
		f.push("/api/ingest/alerts", token, map[string]any{"alerts": []model.EnrichedAlert{{
			RuleID: "RT-001", Severity: "HIGH", Message: "Shell started in " + workspace + "-web",
			Event: model.RuntimeEvent{Timestamp: f.clock.now(), ContainerName: workspace + "-web"}, BlastRadius: []string{"ROOT"},
		}}}, http.StatusAccepted)
	}
	h.Wait()
	for _, s := range []*ids{&f.alpha, &f.beta} {
		workspace := "alpha"
		if s == &f.beta {
			workspace = "beta"
		}
		e, err := store.LatestEvaluation(ctx, workspace)
		if err != nil || e == nil {
			t.Fatal(workspace, err)
		}
		for _, finding := range e.Findings {
			switch finding.RuleID {
			case "T-PATH-001":
				s.pathID = finding.ID
			case "T-S3-001":
				s.flawID = finding.ID
			}
		}
		if s.pathID == "" || s.flawID == "" {
			t.Fatalf("%s: findings %+v, warnings %v", workspace, e.Findings, e.Warnings)
		}
	}
	for _, name := range []string{"admin", "va", "vb"} {
		f.signIn(name)
	}
	return f
}

type call struct {
	method, target string
	host, remote   string
	body           io.Reader
	header         map[string]string
	cookie         *http.Cookie
	length         int64
}

func (f *fixture) do(c call) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(c.method, c.target, c.body)
	r.Host = c.host
	if c.host == "" {
		r.Host = "localhost:8081"
	}
	r.RemoteAddr = c.remote
	if c.remote == "" {
		r.RemoteAddr = "127.0.0.1:40000"
	}
	for k, v := range c.header {
		r.Header.Set(k, v)
	}
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	if c.length != 0 {
		r.ContentLength = c.length
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// as makes a request with a user's session; "" is nobody.
func (f *fixture) as(user, method, target string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do(call{method: method, target: target, cookie: f.sessions[user]})
}

// overTLS serves the hub itself, so that other addresses may reach it.
func overTLS(o *Options, _ *hub.Options) { o.TLS = true }

func (f *fixture) login(name, password, remote string, header ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name, "password": password})
	h := map[string]string{"Content-Type": "application/json"}
	for i := 0; i+1 < len(header); i += 2 {
		h[header[i]] = header[i+1]
	}
	return f.do(call{method: http.MethodPost, target: "/api/login", remote: remote, body: strings.NewReader(string(body)), header: h})
}

func (f *fixture) signIn(name string) {
	f.t.Helper()
	w := f.login(name, goodPassword, "")
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
		f.t.Fatalf("sign-in of %s: %d %s", name, w.Code, w.Body)
	}
	var got me
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		f.t.Fatal(err)
	}
	f.sessions[name], f.csrf[name] = w.Result().Cookies()[0], got.CSRF
}

func (f *fixture) push(path, token string, v any, want int) {
	f.t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	w := f.do(call{method: http.MethodPost, target: path, body: strings.NewReader(string(body)),
		header: map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}})
	if w.Code != want {
		f.t.Fatalf("push to %s: %d %s", path, w.Code, w.Body)
	}
}

// get decodes an answer a user is given.
func get[T any](f *fixture, user, target string) T {
	f.t.Helper()
	w := f.as(user, http.MethodGet, target)
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET %s as %s: %d %s", target, user, w.Code, w.Body)
	}
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		f.t.Fatal(err, w.Body.String())
	}
	return v
}
