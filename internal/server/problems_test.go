package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
)

// The answers that say what a user can rely on.
var verdicts = []string{"/api/overview", "/api/findings", "/api/compliance?framework=cis-aws-5.0.0", "/api/sources"}

type verdict struct {
	Complete bool
	Warnings []string
	Problems []string
	Report   *struct{ Complete bool }
}

func (f *fixture) verdict(user, path string) verdict {
	f.t.Helper()
	return get[verdict](f, user, path)
}

func having(list []string, words ...string) int {
	n := 0
	for _, s := range list {
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(s, w) }) {
			n++
		}
	}
	return n
}

// A push that is refused leaves the older result in place. It must not look as
// good as it did.
func TestARefusedPushIsSaidUntilOneSucceeds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if got := f.verdict("va", "/api/overview"); !got.Complete {
		t.Fatal("alpha is not complete to begin with", got.Warnings)
	}
	token := f.tokens["alpha"]
	bad := scanJSON(func(m map[string]any) {
		m["nodes"] = []any{map[string]any{"id": "bucket:aws:b", "type": "BUCKET", "properties": map[string]any{"x‮" + strings.Repeat("y", 3000): 1}}}
	})
	for name, c := range map[string]struct {
		u    upload
		want int
		why  string
	}{
		"refused":    {upload{body: bad}, 400, "not known"},
		"too large":  {upload{body: []byte("{}"), length: 1 << 40}, 413, "over a limit"},
		"wrong form": {upload{body: []byte("{}"), kind: "text/plain"}, 415, "application/json"},
	} {
		c.u.token = token
		if got := f.send(c.u); got != c.want {
			t.Fatalf("%s: %d", name, got)
		}
		for _, path := range verdicts {
			got := f.verdict("va", path)
			if got.Complete || got.Report != nil && got.Report.Complete {
				t.Errorf("%s: %s is shown as complete", name, path)
			}
			if having(got.Warnings, "aws:111122223333", "did not get through", c.why) != 1 || len(got.Problems) != 1 {
				t.Errorf("%s: %s: warnings %q", name, path, got.Warnings)
			}
			if len(got.Problems) == 1 && (len(got.Problems[0]) > 500 || strings.ContainsRune(got.Problems[0], '‮')) {
				t.Errorf("%s: what was sent is repeated: %q", name, got.Problems[0])
			}
		}
		if got := f.verdict("vb", "/api/overview"); !got.Complete || len(got.Problems) != 0 {
			t.Errorf("%s: another workspace is told: %v", name, got.Problems)
		}
	}

	// It is kept in the database, so a restart does not forget it.
	o := f.options
	again, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	f.handler = again
	if got := f.verdict("va", "/api/overview"); got.Complete || len(got.Problems) != 1 {
		t.Errorf("after a restart: %+v", got)
	}

	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	f.push("/api/ingest/scan", token, scan, http.StatusAccepted)
	f.hub.Wait()
	for _, path := range verdicts {
		if got := f.verdict("va", path); !got.Complete || len(got.Problems) != 0 {
			t.Errorf("after a good push: %s: %v %q", path, got.Complete, got.Warnings)
		}
	}

	// Alerts that do not arrive are said too, and end with alerts that do.
	if got := f.send(upload{path: "/api/ingest/alerts", token: token, body: []byte(`{"alerts":[{"severity":"LOW"}]}`)}); got != 400 {
		t.Fatal(got)
	}
	if got := f.verdict("va", "/api/overview"); got.Complete || having(got.Problems, "aws:111122223333", "alerts") != 1 {
		t.Errorf("a refused alert: %+v", got.Problems)
	}
	// A good scan says nothing about the alerts.
	f.push("/api/ingest/scan", token, scan, http.StatusAccepted)
	f.hub.Wait()
	if got := f.verdict("va", "/api/overview"); len(got.Problems) != 1 {
		t.Errorf("after a scan: %+v", got.Problems)
	}
	f.push("/api/ingest/alerts", token, map[string]any{"alerts": []model.EnrichedAlert{{RuleID: "R", Severity: "LOW"}}}, http.StatusAccepted)
	if got := f.verdict("va", "/api/overview"); len(got.Problems) != 0 {
		t.Errorf("after alerts: %+v", got.Problems)
	}
}

func TestAnOlderScanIsAnsweredWithAConflict(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now().Add(-time.Hour))
	body, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	w := f.do(call{method: "POST", target: "/api/ingest/scan", body: strings.NewReader(string(body)),
		header: map[string]string{"Authorization": "Bearer " + f.tokens["alpha"], "Content-Type": "application/json"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "newer scan") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// A host whose clock went back would otherwise go on unheard.
	if got := f.verdict("va", "/api/overview"); got.Complete || having(got.Problems, "newer scan") != 1 {
		t.Errorf("%+v", got)
	}
}

// An evaluation does not age by itself: a source that stopped reporting has to
// show when it is read, not only when something else arrives.
func TestAnOldSourceIsNotComplete(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const sentence = "aws alpha-account was last scanned"
	f.clock.advance(7 * 24 * time.Hour)
	f.signIn("va")
	for _, path := range verdicts {
		if got := f.verdict("va", path); !got.Complete {
			t.Errorf("after 7 days: %s: %q", path, got.Warnings)
		}
	}
	f.clock.advance(24 * time.Hour)
	f.signIn("va")
	for _, path := range verdicts {
		got := f.verdict("va", path)
		if got.Complete || got.Report != nil && got.Report.Complete {
			t.Errorf("after 8 days: %s is complete", path)
		}
		if having(got.Warnings, sentence+" 8 days ago") != 1 || having(got.Warnings, sentence) != 1 {
			t.Errorf("after 8 days: %s: %q", path, got.Warnings)
		}
	}
	// An evaluation made when the source was already old says so itself. The
	// reader is told once, and the count of today.
	f.hub.Evaluate("alpha")
	f.hub.Wait()
	f.clock.advance(3 * 24 * time.Hour)
	f.signIn("va")
	got := f.verdict("va", "/api/findings")
	if having(got.Warnings, sentence+" 11 days ago") != 1 || having(got.Warnings, sentence) != 1 {
		t.Errorf("warnings %q", got.Warnings)
	}
}

// Without a hub too: the database of a timer that stopped must not stay good.
func TestAnOldScanOfTheLocalDatabaseIsNotComplete(t *testing.T) {
	f := newFixture(t)
	o := f.options
	o.Hub = nil
	o.Now = func() time.Time { return f.clock.now().AddDate(1, 0, 0) }
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	if err := f.store.SaveScan(context.Background(), "default", scan); err != nil {
		t.Fatal(err)
	}
	e := f.hubJudge([]model.Scan{*scan}, f.clock.now())
	if err := f.store.SaveEvaluation(context.Background(), "default", e); err != nil {
		t.Fatal(err)
	}
	h, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/findings", nil))
	var got verdict
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Complete || having(got.Warnings, "was last scanned 365 days ago") != 1 {
		t.Errorf("%+v", got)
	}
}

func TestForwardedAddressWithAPort(t *testing.T) {
	s := &server{o: Options{BehindTLSProxy: true}}
	for header, want := range map[string]string{
		"203.0.113.7":                        "203.0.113.7",
		"203.0.113.7:51234":                  "203.0.113.7",
		"[2001:db8::1]:443":                  "2001:db8::/64",
		"[2001:db8::1]":                      "2001:db8::/64",
		"2001:db8::1":                        "2001:db8::/64",
		"[::ffff:203.0.113.7]:80":            "203.0.113.7",
		"198.51.100.9, 203.0.113.7:1":        "203.0.113.7",
		"203.0.113.7:1, 198.51.100.9":        "198.51.100.9",
		"203.0.113.7:x":                      "10.0.0.5",
		"unknown":                            "10.0.0.5",
		"":                                   "10.0.0.5",
		"203.0.113.7, ":                      "10.0.0.5",
		"example.com:80":                     "10.0.0.5",
		"[203.0.113.7]:80 , [2001:db8::2]:9": "2001:db8::/64",
	} {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = "10.0.0.5:1000"
		r.Header.Set("X-Forwarded-For", header)
		if got := s.address(r); got != want {
			t.Errorf("%q: counted against %q, want %q", header, got, want)
		}
	}
	// A line the client sent does not come after the proxy's.
	r := httptest.NewRequest("POST", "/api/login", nil)
	r.RemoteAddr = "10.0.0.5:1000"
	r.Header.Add("X-Forwarded-For", "192.0.2.66")
	r.Header.Add("X-Forwarded-For", "203.0.113.7:5")
	if got := s.address(r); got != "203.0.113.7" {
		t.Error(got)
	}
}

// The port changes with every connection; the limit must not.
func TestAPortDoesNotGetRoundTheSignInLimit(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *Options, _ *hub.Options) { o.BehindTLSProxy = true })
	f.clock.advance(time.Minute)
	var codes []int
	for i := range 6 {
		codes = append(codes, f.login(fmt.Sprintf("x%d", i), "wrong wrong wrong", "10.0.0.1:1", "X-Forwarded-For", fmt.Sprintf("192.0.2.9:%d", 4000+i)).Code)
	}
	if !slices.Equal(codes, []int{401, 401, 401, 401, 401, 429}) {
		t.Error(codes)
	}
	// And somebody else behind the same proxy is not locked out with them.
	if got := f.login("y", "wrong wrong wrong", "10.0.0.1:1", "X-Forwarded-For", "192.0.2.10:4000").Code; got != 401 {
		t.Error(got)
	}
}

// A sender that stops in the middle is not waited for, past the ten seconds that
// other requests get too.
func TestAStalledUploadIsAnswered(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(_ *Options, ho *hub.Options) { ho.Limits.UploadGrace = 300 * time.Millisecond })
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	body, more := io.Pipe()
	defer more.Close()
	go func() { _, _ = more.Write([]byte(`{"source":`)) }()
	req, err := http.NewRequest("POST", srv.URL+"/api/ingest/scan", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.tokens["alpha"])
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestTimeout || time.Since(start) > 5*time.Second {
		t.Errorf("%d after %s", res.StatusCode, time.Since(start))
	}
	if got := f.verdict("va", "/api/overview"); got.Complete || having(got.Problems, "too slowly") != 1 {
		t.Errorf("%+v", got)
	}
}

func TestAlertsArePagedWithTheirCount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	for i := range 12_000 {
		if err := f.store.SaveAlert(ctx, "alpha", model.EnrichedAlert{RuleID: fmt.Sprint(i), Severity: "LOW"}); err != nil {
			t.Fatal(err)
		}
	}
	type page struct {
		Alerts []model.EnrichedAlert
		Total  int
	}
	// One alert is there from the fixture.
	got := get[page](f, "va", "/api/alerts?limit=2&offset=11999")
	if got.Total != 12_001 || len(got.Alerts) != 2 || got.Alerts[0].RuleID != "0" || got.Alerts[1].RuleID != "RT-001" {
		t.Errorf("total %d, %+v", got.Total, got.Alerts)
	}
}
