package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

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

func testHub(t *testing.T, judge Judge) (*Hub, *graph.Store, *clock) {
	t.Helper()
	store, err := graph.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{at: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	h, err := New(Options{Store: store, Judge: judge, Now: c.now, Log: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close(); store.Close() })
	return h, store, c
}

const password = "correct horse battery"

func TestRoles(t *testing.T) {
	for text, want := range map[string]Role{
		"admin":         {Admin: true},
		"viewer:a":      {Workspaces: []string{"a"}},
		"viewer:a,b.c":  {Workspaces: []string{"a", "b.c"}},
		"viewer:team_1": {Workspaces: []string{"team_1"}},
	} {
		got, err := ParseRole(text)
		if err != nil || got.Admin != want.Admin || !slices.Equal(got.Workspaces, want.Workspaces) || got.String() != text {
			t.Errorf("%q = %+v, %v", text, got, err)
		}
	}
	// Whatever does not parse must give nothing.
	for _, text := range []string{"", "viewer", "viewer:", "viewer:a,", "viewer:*", "viewer:A", "Admin", "admin:a", "owner",
		"viewer:a b", "viewer:a:b", "viewer:" + strings.Repeat("a,", 100) + "a"} {
		if r, err := ParseRole(text); err == nil {
			t.Errorf("%q was accepted as %+v", text, r)
		}
	}
	viewer := Role{Workspaces: []string{"a"}}
	if !viewer.Allows("a") || viewer.Allows("b") || viewer.Allows("") || !(Role{Admin: true}).Allows("b") || (Role{}).Allows("a") {
		t.Error("Allows is wrong")
	}
}

func TestPasswordsAndSignIn(t *testing.T) {
	ctx := context.Background()
	h, store, c := testHub(t, nil)
	for name, add := range map[string]error{
		"short password":  h.AddUser(ctx, "ann", "elevenchars", Role{Admin: true}),
		"long password":   h.AddUser(ctx, "ann", strings.Repeat("x", 1025), Role{Admin: true}),
		"upper case name": h.AddUser(ctx, "Ann", password, Role{Admin: true}),
		"no workspaces":   h.AddUser(ctx, "ann", password, Role{}),
		"bad workspace":   h.AddUser(ctx, "ann", password, Role{Workspaces: []string{"a,b"}}),
		"admin with list": h.AddUser(ctx, "ann", password, Role{Admin: true, Workspaces: []string{"a"}}),
	} {
		if add == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Twelve characters are twelve characters, not twelve bytes.
	if CheckPassword(strings.Repeat("é", 11)) == nil || CheckPassword(strings.Repeat("é", 12)) != nil {
		t.Error("the length is not counted in characters")
	}
	if err := h.AddUser(ctx, "ann", password, Role{Admin: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.AddUser(ctx, "ann", password, Role{Admin: true}); !errors.Is(err, graph.ErrExists) {
		t.Fatal(err)
	}

	stored, err := store.UserByName(ctx, "ann")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(stored.PasswordHash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || parts[1] != "600000" || strings.Contains(stored.PasswordHash, password) {
		t.Fatalf("stored as %q", stored.PasswordHash)
	}
	if salt, err := base64.RawStdEncoding.DecodeString(parts[2]); err != nil || len(salt) != 16 {
		t.Fatalf("salt %q", parts[2])
	}
	again, err := hashPassword(password, passwordRounds)
	if err != nil || again == stored.PasswordHash {
		t.Fatalf("the salt does not change: %v", err)
	}
	// A hash that was weakened in the database is not accepted.
	weak, _ := hashPassword(password, 1000)
	if verifyPassword(weak, password) || !verifyPassword(again, password) || verifyPassword(again, password+"x") {
		t.Fatal("verifyPassword is wrong")
	}

	secret, u, err := h.Login(ctx, "ann", password)
	if err != nil || u.Name != "ann" || !u.Role.Admin || len(secret) != 43 {
		t.Fatalf("sign-in: %v %+v %q", err, u, secret)
	}
	for name, try := range map[string][2]string{"wrong": {"ann", password + "x"}, "unknown": {"bob", password}, "malformed": {"an n", password}, "empty": {"", ""}} {
		if s, _, err := h.Login(ctx, try[0], try[1]); !errors.Is(err, ErrCredentials) || s != "" {
			t.Errorf("%s: %q %v", name, s, err)
		}
	}
	// The database holds the hash of the session, not the secret.
	if u, err := store.SessionUser(ctx, secret, c.now()); err != nil || u != nil {
		t.Fatalf("the secret is stored as it is: %+v %v", u, err)
	}
	if u, err := h.Session(ctx, secret); err != nil || u == nil {
		t.Fatal(u, err)
	}
	c.advance(12*time.Hour - time.Second)
	if u, _ := h.Session(ctx, secret); u == nil {
		t.Fatal("the session ended early")
	}
	c.advance(time.Second)
	if u, _ := h.Session(ctx, secret); u != nil {
		t.Fatal("the session outlived 12 hours")
	}

	secret, _, err = h.Login(ctx, "ann", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetPassword(ctx, "ann", "another long password"); err != nil {
		t.Fatal(err)
	}
	if u, _ := h.Session(ctx, secret); u != nil {
		t.Fatal("the session outlived a password change")
	}
	for _, err := range []error{h.SetPassword(ctx, "bob", password), h.SetRole(ctx, "bob", Role{Admin: true}), h.RemoveUser(ctx, "bob"), h.RevokeToken(ctx, "none")} {
		if !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
	}
}

// An unknown user must cost what a wrong password costs, or the time tells which
// names exist.
func TestUnknownUserCostsTheSame(t *testing.T) {
	ctx := context.Background()
	h, _, _ := testHub(t, nil)
	if err := h.AddUser(ctx, "ann", password, Role{Admin: true}); err != nil {
		t.Fatal(err)
	}
	took := func(name string) time.Duration {
		best := time.Hour
		for range 3 {
			start := time.Now()
			_, _, _ = h.Login(ctx, name, "not the password at all")
			best = min(best, time.Since(start))
		}
		return best
	}
	known := took("ann")
	for _, name := range []string{"nobody", "Not A Name"} {
		if got := took(name); got < known/2 {
			t.Errorf("%q answered in %s, a known user in %s", name, got, known)
		}
	}
}

func TestTokens(t *testing.T) {
	ctx := context.Background()
	h, store, c := testHub(t, nil)
	for name, args := range map[string][2]string{
		"workspace":    {"Team A", "aws:111122223333"},
		"no kind":      {"a", "111122223333"},
		"kind":         {"a", "ftp:x"},
		"no id":        {"a", "aws:"},
		"control":      {"a", "aws:1\n2"},
		"long id":      {"a", "aws:" + strings.Repeat("1", 257)},
		"no" + " name": {"", "aws:1"},
	} {
		if _, _, err := h.CreateToken(ctx, args[0], args[1], time.Time{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, _, err := h.CreateToken(ctx, "a", "aws:1", c.now()); err == nil {
		t.Error("an expiry that is now was accepted")
	}
	secret, made, err := h.CreateToken(ctx, "a", "aws:111122223333", c.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "kst_") || len(secret) != 47 || made.Hash != "" {
		t.Fatalf("token %q %+v", secret, made)
	}
	list, _ := h.Tokens(ctx)
	if raw, _ := json.Marshal(list); strings.Contains(string(raw), secret) {
		t.Fatal("the list shows the token")
	}
	if got, err := store.TokenByHash(ctx, secret); err != nil || got != nil {
		t.Fatal("the token is stored as it is")
	}
	got, err := h.CheckToken(ctx, secret)
	if err != nil || got.Workspace != "a" || got.Source != "aws:111122223333" {
		t.Fatal(got, err)
	}
	if list, _ = h.Tokens(ctx); !list[0].LastUsed.Equal(c.now()) {
		t.Errorf("last used %v", list[0].LastUsed)
	}
	for _, bad := range []string{"", "kst_", secret[:46], secret + "a", "kst_" + strings.Repeat("A", 43), "xxx_" + secret[4:], strings.ToUpper(secret)} {
		if _, err := h.CheckToken(ctx, bad); !errors.Is(err, ErrToken) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	c.advance(time.Hour)
	if _, err := h.CheckToken(ctx, secret); !errors.Is(err, ErrToken) {
		t.Errorf("an expired token: %v", err)
	}
	forever, made, err := h.CreateToken(ctx, "a", "docker:h", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c.advance(10 * 365 * 24 * time.Hour)
	if _, err := h.CheckToken(ctx, forever); err != nil {
		t.Error(err)
	}
	if err := h.RevokeToken(ctx, made.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.CheckToken(ctx, forever); !errors.Is(err, ErrToken) {
		t.Errorf("a revoked token: %v", err)
	}
}

func saveScan(t *testing.T, store *graph.Store, workspace, id string, at time.Time) {
	t.Helper()
	scan := &model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: id}, TakenAt: at, Complete: true}
	if err := store.SaveScan(context.Background(), workspace, scan); err != nil {
		t.Fatal(err)
	}
}

func TestOneEvaluationOfAWorkspaceAtATime(t *testing.T) {
	var running, worst, runs atomic.Int32
	var inFlight sync.Map
	release := make(chan struct{})
	judge := func(scans []model.Scan, at time.Time) *graph.Evaluation {
		mine, _ := inFlight.LoadOrStore(scans[0].Source.ID, new(atomic.Int32))
		if n := mine.(*atomic.Int32).Add(1); n > 1 {
			worst.Store(n)
		}
		running.Add(1)
		runs.Add(1)
		<-release
		running.Add(-1)
		mine.(*atomic.Int32).Add(-1)
		return &graph.Evaluation{TakenAt: at}
	}
	h, store, c := testHub(t, judge)
	saveScan(t, store, "a", "a", c.now())
	saveScan(t, store, "b", "b", c.now())
	for range 20 {
		h.Evaluate("a")
		h.Evaluate("b")
	}
	for running.Load() < 2 { // the two workspaces run side by side
		time.Sleep(time.Millisecond)
	}
	if evaluating, _ := h.Status("a"); !evaluating {
		t.Error("a is not shown as evaluating")
	}
	close(release)
	h.Wait()
	// Forty requests are a run and one more for each workspace.
	if worst.Load() != 0 || runs.Load() > 4 || runs.Load() < 2 {
		t.Errorf("at once %d, runs %d", worst.Load(), runs.Load())
	}
	if evaluating, failed := h.Status("a"); evaluating || failed {
		t.Error("a is still shown as evaluating")
	}
	h.Close()
	before := runs.Load()
	h.Evaluate("a")
	h.Wait()
	if runs.Load() != before {
		t.Error("evaluated after Close")
	}
}

func TestAFailedEvaluationIsSaid(t *testing.T) {
	h, store, c := testHub(t, func([]model.Scan, time.Time) *graph.Evaluation { panic("broken rules") })
	saveScan(t, store, "a", "a", c.now())
	h.Evaluate("a")
	h.Wait()
	if _, failed := h.Status("a"); !failed {
		t.Error("the failure is not reported")
	}
}

func TestNewCatchesUp(t *testing.T) {
	h, store, c := testHub(t, nil)
	saveScan(t, store, "a", "a", c.now())
	h.Close()
	var runs atomic.Int32
	judge := func(scans []model.Scan, at time.Time) *graph.Evaluation {
		runs.Add(1)
		return &graph.Evaluation{TakenAt: at, Sources: []graph.SourceState{{Source: scans[0].Source, TakenAt: scans[0].TakenAt}}}
	}
	for range 2 {
		again, err := New(Options{Store: store, Judge: judge, Now: c.now})
		if err != nil {
			t.Fatal(err)
		}
		again.Close()
	}
	if runs.Load() != 1 {
		t.Errorf("%d evaluations; one was missing, and then none", runs.Load())
	}
}

func TestLimitsCanOnlyBeLowered(t *testing.T) {
	got := Limits{Compressed: 1 << 40, Opened: 10, Nodes: -1, Edges: 3_000_000, Alerts: 5}.bounded()
	want := DefaultLimits
	want.Opened, want.Alerts = 10, 5
	if got != want {
		t.Errorf("%+v", got)
	}
	if DefaultLimits.Compressed != 64<<20 || DefaultLimits.Opened != 512<<20 || DefaultLimits.Nodes != 500_000 || DefaultLimits.Edges != 2_000_000 || maxText != 4096 {
		t.Error("the limits are not those of the architecture")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(5, time.Minute)
	now := time.Unix(0, 0)
	for i := range 5 {
		if !l.Attempt("a", now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("refused too early", i)
		}
	}
	if l.Attempt("a", now.Add(10*time.Second)) || !l.Attempt("b", now) {
		t.Fatal("the sixth of a key is refused, and only of that key")
	}
	l.Succeeded("b")
	for range 5 {
		if !l.Attempt("b", now) {
			t.Fatal("a success was counted")
		}
	}
	if !l.Attempt("a", now.Add(time.Minute)) {
		t.Fatal("a minute later there is room again")
	}
}

func TestClientAddress(t *testing.T) {
	token := "kst_" + strings.Repeat("A", 43)
	for address, ok := range map[string]bool{
		"https://hub.example.com":             true,
		"https://hub.example.com:8443/base/":  true,
		"http://127.0.0.1:8081":               true,
		"http://localhost:8081":               true,
		"http://[::1]:8081":                   true,
		"http://hub.example.com":              false,
		"http://192.0.2.1":                    false,
		"http://127.0.0.1.example.com":        false,
		"ftp://hub.example.com":               false,
		"hub.example.com":                     false,
		"https://user:pw@hub.example.com":     false,
		"https://hub.example.com/?token=x":    false,
		"https://hub.example.com/#x":          false,
		"https://":                            false,
		"https://hub.example.com/%zz":         false,
		"https:hub.example.com":               false,
		"http://localhost.example.com:8081/x": false,
	} {
		_, err := NewClient(address, token)
		if (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
		if err != nil && (strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "token=x") || strings.Contains(err.Error(), token)) {
			t.Errorf("%s: the error quotes too much: %v", address, err)
		}
	}
	for _, bad := range []string{"", "kst_short", strings.Repeat("A", 47), token[:46] + "\n"} {
		if _, err := NewClient("https://hub.example.com", bad); err == nil || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
}

func TestClientPush(t *testing.T) {
	token := "kst_" + strings.Repeat("B", 43)
	var got []string
	var other atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	defer elsewhere.Close()
	status := http.StatusAccepted
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Encoding") != "gzip" || r.Method != http.MethodPost {
			t.Errorf("request: %v", r.Header)
		}
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		body, _ := io.ReadAll(z)
		got = append(got, r.URL.Path+" "+string(body))
		if status/100 == 3 {
			http.Redirect(w, r, elsewhere.URL, status)
			return
		}
		w.WriteHeader(status)
		// A server that echoes the token must not get it into a log.
		io.WriteString(w, "no \x1b[31m"+r.Header.Get("Authorization"))
	}))
	defer server.Close()
	c, err := NewClient(server.URL+"/hub/", token)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	long := strings.Repeat("é", 3000)
	scan := &model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: "h"}, TakenAt: time.Unix(1, 0), Warnings: []string{long}}
	if err := c.PushScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if scan.Warnings[0] != long {
		t.Error("the caller's scan was changed")
	}
	if !strings.HasPrefix(got[0], "/hub/api/ingest/scan {") || strings.Contains(got[0], long) {
		t.Errorf("sent %.80q", got[0])
	}
	if err := c.PushAlerts(ctx, make([]model.EnrichedAlert, 1001)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || !strings.HasPrefix(got[3], "/hub/api/ingest/alerts ") {
		t.Errorf("%d requests", len(got))
	}
	if err := c.PushAlerts(ctx, nil); err != nil || len(got) != 4 {
		t.Error("nothing to send sent something", err)
	}

	host := strings.TrimPrefix(server.URL, "http://")
	for _, code := range []int{http.StatusUnauthorized, http.StatusInternalServerError, http.StatusFound, http.StatusTemporaryRedirect} {
		status = code
		err := c.PushScan(ctx, scan)
		if err == nil || !strings.Contains(err.Error(), host) {
			t.Fatalf("%d: %v", code, err)
		}
		for _, secret := range []string{token, "/hub", "/api/", "\x1b", elsewhere.URL} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%d: the error holds %q: %v", code, secret, err)
			}
		}
	}
	if other.Load() != 0 {
		t.Error("a redirect was followed")
	}
	server.Close()
	err = c.PushScan(ctx, scan)
	if err == nil || strings.Contains(err.Error(), "/api/") || strings.Contains(err.Error(), "/hub") {
		t.Errorf("a hub that is gone: %v", err)
	}
}

func TestBoundedReader(t *testing.T) {
	b := &bounded{r: bytes.NewReader(make([]byte, 100)), left: 10, item: 100}
	n, err := io.Copy(io.Discard, b)
	if !errors.Is(err, ErrTooLarge) || n > 11 {
		t.Error(n, err)
	}
	b = &bounded{r: bytes.NewReader(make([]byte, 10)), left: 10, item: 10}
	if n, err := io.Copy(io.Discard, b); err != nil || n != 10 {
		t.Error("exactly the limit is allowed", n, err)
	}
}
