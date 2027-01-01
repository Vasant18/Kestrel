package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/hub"
)

// The routes of docs/architecture.md, and what each one needs. A route that is
// added has to be added here, and is then tried with every role.
var wantRoutes = map[string]access{
	"GET /": public, "GET /api/me": session, "GET /api/workspaces": session,
	"GET /api/overview": scoped, "GET /api/findings": scoped, "GET /api/finding": scoped, "GET /api/graph": scoped,
	"GET /api/resources": scoped, "GET /api/resource": scoped, "GET /api/identities": scoped,
	"GET /api/compliance": scoped, "GET /api/alerts": scoped, "GET /api/sources": scoped,
	"POST /api/login": public, "POST /api/logout": session,
	"POST /api/ingest/scan": ingest, "POST /api/ingest/alerts": ingest,
}

func TestEveryRouteIsListed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	got := map[string]access{}
	for _, r := range (&server{o: f.options}).routes() {
		got[r.method+" "+r.path] = r.access
	}
	if len(got) != len(wantRoutes) {
		t.Errorf("%d routes, %d listed", len(got), len(wantRoutes))
	}
	for name, a := range wantRoutes {
		if g, ok := got[name]; !ok || g != a {
			t.Errorf("%s: access %v, listed %v", name, g, a)
		}
	}
}

// ask returns a query that asks a route for things of one tenant.
func ask(path string, id ids, extra url.Values) string {
	q := url.Values{}
	switch path {
	case "/api/finding":
		q.Set("id", id.pathID)
	case "/api/graph":
		q.Set("finding", id.pathID)
	case "/api/resource":
		q.Set("id", id.machine)
	case "/api/compliance":
		q.Set("framework", "cis-aws-5.0.0")
	case "/api/findings":
		q.Set("source", id.source.Key())
		q.Set("state", "all")
	case "/api/resources":
		q.Set("source", id.source.Key())
	}
	for k, v := range extra {
		q[k] = v
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// secretsOf are the words that only one tenant's data holds. What a request
// itself named is left out, since an error may repeat nothing of it anyway.
func secretsOf(id ids, name string) []string {
	return []string{name + "-web", name + "-role", name + "-bucket", name + "-account", "CVE-2026-" + name, id.source.ID}
}

func TestEveryRouteEveryRole(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	other := map[string]ids{"va": f.beta, "vb": f.alpha}
	otherName := map[string]string{"va": "beta", "vb": "alpha"}
	own := map[string]string{"va": "alpha", "vb": "beta"}
	tenant := map[string]ids{"alpha": f.alpha, "beta": f.beta}

	for _, r := range (&server{o: f.options}).routes() {
		if r.method != http.MethodGet {
			continue
		}
		for _, user := range []string{"", "admin", "va", "vb"} {
			for _, workspace := range []string{"", "alpha", "beta", "nothing", "default"} {
				for _, asked := range []string{"alpha", "beta"} {
					extra := url.Values{}
					if workspace != "" {
						extra.Set("workspace", workspace)
					}
					target := ask(r.path, tenant[asked], extra)
					w := f.as(user, http.MethodGet, target)

					// Which workspace is read, and whether the user may.
					effective := workspace
					if effective == "" {
						// An admin is shown the first workspace, there being no "default".
						effective = map[string]string{"": "alpha", "admin": "alpha", "va": "alpha", "vb": "beta"}[user]
					}
					want := http.StatusOK
					switch {
					case r.access == public:
					case user == "":
						want = http.StatusUnauthorized
					case r.access == session:
					case user != "admin" && effective != own[user]:
						want = http.StatusForbidden
					case slices.Contains([]string{"/api/finding", "/api/graph", "/api/resource"}, r.path) && effective != asked:
						want = http.StatusNotFound
					}
					if w.Code != want {
						t.Errorf("%q GET %s = %d, want %d: %s", user, target, w.Code, want, w.Body)
					}
					body := w.Body.String()
					if user == "va" || user == "vb" || user == "" {
						hidden := secretsOf(other[user], otherName[user])
						if user == "" {
							hidden = append(secretsOf(f.alpha, "alpha"), secretsOf(f.beta, "beta")...)
						}
						// The dashboard page is the same for everyone and holds no data.
						for _, word := range hidden {
							if r.path != "/" && strings.Contains(body, word) {
								t.Errorf("%q GET %s shows %q: %s", user, target, word, body)
							}
						}
						if user != "" && r.path != "/" && strings.Contains(body, `"`+otherName[user]+`"`) {
							t.Errorf("%q GET %s names the other workspace", user, target)
						}
					}
				}
			}
		}
	}
}

// A test that shows nothing leaks must also see that the data is there.
func TestTheViewerSeesTheirOwn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for target, words := range map[string][]string{
		ask("/api/overview", f.alpha, nil):   {"alpha-web", "alpha-role"},
		ask("/api/findings", f.alpha, nil):   {"alpha-web", "alpha-bucket", f.alpha.pathID, f.alpha.flawID},
		ask("/api/finding", f.alpha, nil):    {"alpha-web"},
		ask("/api/graph", f.alpha, nil):      {"alpha-web", "alpha-role", "alpha-bucket", "CVE-2026-alpha"},
		ask("/api/resources", f.alpha, nil):  {"alpha-web", "alpha-bucket"},
		ask("/api/resource", f.alpha, nil):   {"alpha-role", "CVE-2026-alpha"},
		ask("/api/identities", f.alpha, nil): {"alpha-role"},
		ask("/api/alerts", f.alpha, nil):     {"Shell started in alpha-web"},
		ask("/api/sources", f.alpha, nil):    {"alpha-account"},
		ask("/api/compliance", f.alpha, nil): {`"2.1.4"`, `"fail"`, `"not_covered"`},
		"/api/workspaces":                    {`["alpha"]`},
		"/api/me":                            {`"role":"viewer"`},
	} {
		body := f.as("va", http.MethodGet, target).Body.String()
		for _, word := range words {
			if !strings.Contains(body, word) {
				t.Errorf("GET %s lacks %q: %s", target, word, body)
			}
		}
	}
	if got := get[struct{ Workspaces []string }](f, "admin", "/api/workspaces"); !slices.Equal(got.Workspaces, []string{"alpha", "beta"}) {
		t.Errorf("admin sees %v", got.Workspaces)
	}
}

func TestOtherMethods(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, r := range (&server{o: f.options}).routes() {
		for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
			if method == r.method {
				continue
			}
			w := f.do(call{method: method, target: r.path, cookie: f.sessions["admin"],
				header: map[string]string{"Authorization": "Bearer " + f.tokens["alpha"], "X-CSRF-Token": f.csrf["admin"]}})
			if w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d", method, r.path, w.Code)
			}
		}
	}
	if w := f.as("admin", http.MethodHead, "/api/findings"); w.Code != http.StatusOK {
		t.Errorf("HEAD = %d", w.Code)
	}
}

func TestSignInCookieAndHeaders(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	c := f.sessions["va"]
	if c.Name != "kestrel_session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge != 43200 || c.Domain != "" {
		t.Errorf("cookie %+v", c)
	}
	for _, target := range []string{"/", "/api/me", "/api/findings", "/nothing", "/api/login"} {
		h := f.as("va", http.MethodGet, target).Header()
		for name, want := range map[string]string{
			"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
			"Cross-Origin-Resource-Policy": "same-origin", "Access-Control-Allow-Origin": "", "Strict-Transport-Security": "",
		} {
			if got := h.Get(name); got != want {
				t.Errorf("%s: %s = %q", target, name, got)
			}
		}
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-") {
			t.Errorf("%s: CSP %q", target, csp)
		}
	}
	if got := f.do(call{method: "GET", target: "/api/me", host: "evil.example", cookie: c}).Code; got != http.StatusForbidden {
		t.Errorf("a foreign Host on a hub = %d", got)
	}
	// The answers to a wrong password and to an unknown name are the same.
	a, b := f.login("va", "wrong wrong wrong", ""), f.login("nobody", "wrong wrong wrong", "")
	if a.Code != 401 || b.Code != 401 || a.Body.String() != b.Body.String() || len(a.Result().Cookies())+len(b.Result().Cookies()) != 0 {
		t.Errorf("%d %q, %d %q", a.Code, a.Body, b.Code, b.Body)
	}

	behind := newFixture(t, func(o *Options, _ *hub.Options) { o.BehindTLSProxy = true })
	if c := behind.sessions["va"]; c.Name != "__Host-kestrel_session" || !c.Secure {
		t.Errorf("cookie behind a proxy %+v", c)
	}
	if got := behind.as("va", "GET", "/api/me").Header().Get("Strict-Transport-Security"); got == "" {
		t.Error("no HSTS behind a TLS proxy")
	}
}

func TestSignInFromElsewhereIsRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for name, header := range map[string][]string{
		"another site":   {"Sec-Fetch-Site", "cross-site"},
		"sibling site":   {"Sec-Fetch-Site", "same-site"},
		"another origin": {"Origin", "http://evil.example"},
		"another port":   {"Origin", "http://localhost:9999"},
		"opaque origin":  {"Origin", "null"},
	} {
		if w := f.login("va", goodPassword, "", header...); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := f.login("va", goodPassword, "", "Origin", "http://localhost:8081", "Sec-Fetch-Site", "same-origin"); w.Code != 200 {
		t.Errorf("the dashboard itself: %d %s", w.Code, w.Body)
	}
	// A form of another page can send these types without asking.
	for _, kind := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""} {
		w := f.do(call{method: "POST", target: "/api/login", body: strings.NewReader(`{"name":"va","password":"` + goodPassword + `"}`), header: map[string]string{"Content-Type": kind}})
		if w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%q: %d", kind, w.Code)
		}
	}
	for name, body := range map[string]string{
		"not JSON": "name=va", "unknown field": `{"name":"va","password":"x","admin":true}`,
		"two objects": `{"name":"va","password":"x"}{}`, "too big": `{"name":"va","password":"` + strings.Repeat("x", 5000) + `"}`,
	} {
		w := f.do(call{method: "POST", target: "/api/login", body: strings.NewReader(body), header: map[string]string{"Content-Type": "application/json"}})
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestLogoutNeedsTheCSRFToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	logout := func(csrf string, header ...string) int {
		h := map[string]string{}
		if csrf != "" {
			h["X-CSRF-Token"] = csrf
		}
		for i := 0; i+1 < len(header); i += 2 {
			h[header[i]] = header[i+1]
		}
		w := f.do(call{method: "POST", target: "/api/logout", cookie: f.sessions["va"], header: h})
		return w.Code
	}
	for name, code := range map[string]int{
		"none":                  logout(""),
		"wrong":                 logout("x"),
		"of another session":    logout(f.csrf["vb"]),
		"the session itself":    logout(f.sessions["va"].Value),
		"right, from elsewhere": logout(f.csrf["va"], "Sec-Fetch-Site", "cross-site"),
	} {
		if code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	if f.as("va", "GET", "/api/me").Code != 200 {
		t.Fatal("a refused sign-out ended the session")
	}
	if w := f.do(call{method: "POST", target: "/api/logout", header: map[string]string{"X-CSRF-Token": f.csrf["va"]}}); w.Code != 401 {
		t.Errorf("without a session: %d", w.Code)
	}
	if code := logout(f.csrf["va"]); code != http.StatusNoContent {
		t.Fatalf("sign-out: %d", code)
	}
	if got := f.as("va", "GET", "/api/me").Code; got != 401 {
		t.Errorf("after sign-out: %d", got)
	}
	if f.as("vb", "GET", "/api/me").Code != 200 {
		t.Error("another session ended too")
	}
}

func TestSessionsEnd(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	status := func(user string) int { return f.as(user, "GET", "/api/findings").Code }

	if err := f.hub.SetPassword(ctx, "va", "a different long password"); err != nil {
		t.Fatal(err)
	}
	if status("va") != 401 || status("vb") != 200 {
		t.Error("a password change ends that user's sessions, and no others", status("va"), status("vb"))
	}
	if err := f.hub.SetRole(ctx, "vb", hub.Role{Workspaces: []string{"alpha"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.as("vb", "GET", "/api/findings?workspace=beta").Code; got != 403 {
		t.Errorf("a role that was taken away still reads: %d", got)
	}
	if err := f.hub.RemoveUser(ctx, "vb"); err != nil {
		t.Fatal(err)
	}
	if status("vb") != 401 {
		t.Error("a removed user still reads")
	}
	f.clock.advance(12*time.Hour - time.Second)
	if status("admin") != 200 {
		t.Error("the session ended early")
	}
	f.clock.advance(time.Second)
	if status("admin") != 401 {
		t.Error("the session outlived 12 hours")
	}
	forged := *f.sessions["admin"]
	forged.Value = strings.Repeat("A", 43)
	if got := f.do(call{method: "GET", target: "/api/findings", cookie: &forged}).Code; got != 401 {
		t.Errorf("a made-up session = %d", got)
	}
}

func TestFailedSignInsAreLimited(t *testing.T) {
	t.Parallel()
	f := newFixture(t, overTLS)
	wrong := func(name, remote string) int { return f.login(name, "wrong wrong wrong", remote).Code }

	// Five from one address, whatever the names.
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if got := wrong(name, "192.0.2.10:1"); got != 401 {
			t.Fatal(name, got)
		}
	}
	if w := f.login("admin", goodPassword, "192.0.2.10:2"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Errorf("a sixth try from the address, even a right one: %d", w.Code)
	}
	// Five for one user, whatever the addresses.
	for i := range 5 {
		if got := wrong("VA", "192.0.2."+string(rune('1'+i))+":1"); got != 401 {
			t.Fatal(i, got)
		}
	}
	if got := f.login("va", goodPassword, "192.0.2.99:1").Code; got != 429 {
		t.Errorf("a sixth try for the user: %d", got)
	}
	if got := f.login("vb", goodPassword, "192.0.2.99:1").Code; got != 200 {
		t.Errorf("another user: %d", got)
	}
	// Without a proxy, X-Forwarded-For is the client's own word.
	if got := f.login("x", "wrong wrong wrong", "192.0.2.10:1", "X-Forwarded-For", "198.51.100.1").Code; got != 429 {
		t.Errorf("X-Forwarded-For got round the limit: %d", got)
	}
	f.clock.advance(time.Minute)
	if got := f.login("va", goodPassword, "192.0.2.10:1").Code; got != 200 {
		t.Errorf("a minute later: %d", got)
	}
	// Signing in does not use the allowance up.
	for range 8 {
		if got := f.login("vb", goodPassword, "192.0.2.20:1").Code; got != 200 {
			t.Fatal("a right password was counted as a failure", got)
		}
	}
	// One IPv6 network is one address.
	for i := range 5 {
		wrong(string(rune('f'+i)), "[2001:db8::"+string(rune('1'+i))+"]:1")
	}
	if got := wrong("z", "[2001:db8::ffff]:1"); got != 429 {
		t.Errorf("another address of the same /64: %d", got)
	}
}

func TestAddressBehindAProxy(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *Options, _ *hub.Options) { o.BehindTLSProxy = true })
	f.clock.advance(time.Minute)
	from := func(forwarded, name string) int {
		return f.login(name, "wrong wrong wrong", "10.0.0.1:1", "X-Forwarded-For", forwarded).Code
	}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		// Only the last entry is the proxy's; what is before it is the client's.
		if got := from("203.0.113."+name+", 198.51.100.7", name); got != 401 {
			t.Fatal(got)
		}
	}
	if got := from("203.0.113.200, 198.51.100.7", "f"); got != 429 {
		t.Errorf("the client's own entries got round the limit: %d", got)
	}
	if got := from("198.51.100.8", "g"); got != 401 {
		t.Errorf("another client behind the proxy is locked out: %d", got)
	}
}

func TestHubWithoutTLSAnswersOnlyThisMachine(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, target := range []string{"/", "/api/me", "/api/findings"} {
		w := f.do(call{method: "GET", target: target, remote: "192.0.2.50:1234", host: "localhost", cookie: f.sessions["admin"]})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s from elsewhere without TLS: %d", target, w.Code)
		}
	}
	behind := newFixture(t, func(o *Options, _ *hub.Options) { o.BehindTLSProxy = true; o.AllowHosts = []string{"hub.example.com"} })
	w := behind.do(call{method: "GET", target: "/", remote: "192.0.2.50:1234", host: "hub.example.com"})
	if w.Code != 200 {
		t.Errorf("behind a proxy: %d", w.Code)
	}
}
