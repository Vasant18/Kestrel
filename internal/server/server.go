// Package server serves the dashboard and its API: read-only for one machine, or
// with a login and ingest as a hub.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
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
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Store is what the API reads.
type Store interface {
	LatestScans(ctx context.Context, workspace string) ([]model.Scan, error)
	LatestEvaluation(ctx context.Context, workspace string) (*graph.Evaluation, error)
	AlertsPage(ctx context.Context, workspace string, limit, offset int) ([]model.EnrichedAlert, int, error)
	PushFailures(ctx context.Context, workspace string) ([]graph.PushFailure, error)
	Workspaces(ctx context.Context) ([]string, error)
}

// Options make the handler.
type Options struct {
	Store Store
	Page  []byte // the dashboard, web.Index
	// AllowHosts are the Host names answered besides loopback.
	AllowHosts []string
	// Rules are the rules in force, for compliance reports.
	Rules *rules.Set

	// Hub turns on login and ingest. Without it the server is read-only, has no
	// login and shows the workspace "default".
	Hub *hub.Hub
	// TLS says that this process serves the hub over TLS, and BehindTLSProxy
	// that a proxy in front does. With neither, a hub answers loopback only.
	TLS            bool
	BehindTLSProxy bool

	Now func() time.Time // nil: time.Now
}

type server struct {
	o     Options
	csp   string
	now   func() time.Time
	views viewCache

	addresses, names, tokens *hub.Limiter
}

const (
	loginFailures = 5 // a minute, for an address and for a user
	tokenFailures = 20
)

// New returns the handler. A request is served only when its Host header names
// loopback or one of AllowHosts, which stops a web page elsewhere from reading
// the findings by pointing its own name at this machine.
func New(o Options) (http.Handler, error) {
	if o.Store == nil {
		return nil, errors.New("server: no store")
	}
	script, err := inlineHash(o.Page, "script")
	if err != nil {
		return nil, err
	}
	style, err := inlineHash(o.Page, "style")
	if err != nil {
		return nil, err
	}
	s := &server{
		o: o, now: o.Now,
		csp: "default-src 'none'; script-src " + script + "; style-src " + style +
			"; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" +
			"; require-trusted-types-for 'script'",
		addresses: hub.NewLimiter(loginFailures, time.Minute),
		names:     hub.NewLimiter(loginFailures, time.Minute),
		tokens:    hub.NewLimiter(tokenFailures, time.Minute),
	}
	if s.now == nil {
		s.now = time.Now
	}
	mux := http.NewServeMux()
	for _, r := range s.routes() {
		mux.HandleFunc(r.method+" "+r.pattern, r.handler)
	}
	return s.guard(mux), nil
}

// access is who a route is for.
type access int

const (
	public  access = iota // anyone who passes the Host check
	session               // a signed-in user; anyone when there is no hub
	scoped                // and only for a workspace the user may read
	ingest                // a token
)

type route struct {
	method, path string
	pattern      string // as the mux takes it
	access       access
	handler      http.HandlerFunc
}

// routes is every route there is. The tests walk it, so that a route that is
// added is also tried with every role.
func (s *server) routes() []route {
	get := func(path string, a access, h http.HandlerFunc) route {
		return route{http.MethodGet, path, path, a, h}
	}
	post := func(path string, a access, h http.HandlerFunc) route {
		return route{http.MethodPost, path, path, a, h}
	}
	data := func(path string, h func(http.ResponseWriter, *http.Request, scope)) route {
		return get(path, scoped, s.scoped(h))
	}
	out := []route{
		{http.MethodGet, "/", "/{$}", public, s.index},
		get("/api/me", session, s.me),
		get("/api/workspaces", session, s.workspaces),
		data("/api/overview", s.overview),
		data("/api/findings", s.findings),
		data("/api/finding", s.finding),
		data("/api/graph", s.graph),
		data("/api/resources", s.resources),
		data("/api/resource", s.resource),
		data("/api/identities", s.identities),
		data("/api/compliance", s.compliance),
		data("/api/alerts", s.alerts),
		data("/api/sources", s.sources),
	}
	if s.o.Hub != nil {
		out = append(out,
			post("/api/login", public, s.login),
			post("/api/logout", session, s.logout),
			post("/api/ingest/scan", ingest, s.ingestScan),
			post("/api/ingest/alerts", ingest, s.ingestAlerts),
		)
	}
	return out
}

func (s *server) secure() bool { return s.o.TLS || s.o.BehindTLSProxy }

func (s *server) guard(next http.Handler) http.Handler {
	writes := map[string]bool{}
	for _, r := range s.routes() {
		if r.method == http.MethodPost {
			writes[r.path] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", s.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if s.o.Hub != nil && s.secure() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "host not allowed; start kestrel serve with --allow-host to add it", http.StatusForbidden)
			return
		}
		// A hub with logins and no TLS must not be reachable from elsewhere,
		// however it was started.
		if s.o.Hub != nil && !s.secure() && r.TLS == nil && !fromLoopback(r.RemoteAddr) {
			http.Error(w, "this hub has no TLS and answers only this machine", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !(r.Method == http.MethodPost && writes[r.URL.Path]) {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func fromLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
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
	return slices.ContainsFunc(s.o.AllowHosts, func(allowed string) bool { return strings.EqualFold(allowed, host) })
}

func (s *server) index(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.o.Page)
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

// ListenOptions say where to listen and how the connection is protected.
type ListenOptions struct {
	Address        string
	Port           int
	CertFile       string
	KeyFile        string
	BehindTLSProxy bool
	Hub            bool
}

// Listen opens the listener. A hub without TLS of its own or a proxy that has it
// starts on loopback only. secure reports whether this listener speaks TLS, for
// Options.TLS.
func Listen(o ListenOptions) (l net.Listener, secure bool, err error) {
	switch {
	case o.Address == "":
		// It would mean every interface without saying so.
		return nil, false, errors.New("the address to listen on must not be empty")
	case (o.CertFile == "") != (o.KeyFile == ""):
		return nil, false, errors.New("--tls-cert and --tls-key are given together")
	case o.CertFile != "" && o.BehindTLSProxy:
		return nil, false, errors.New("give either a certificate or --behind-tls-proxy")
	}
	var config *tls.Config
	if o.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, false, fmt.Errorf("the certificate: %w", err)
		}
		config = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	l, err = net.Listen("tcp", net.JoinHostPort(o.Address, strconv.Itoa(o.Port)))
	if err != nil {
		return nil, false, err
	}
	// The address that was opened is judged, not the name that was given.
	if tcp, ok := l.Addr().(*net.TCPAddr); o.Hub && config == nil && !o.BehindTLSProxy && (!ok || !tcp.IP.IsLoopback()) {
		l.Close()
		return nil, false, errors.New("a hub on an address other than loopback needs --tls-cert and --tls-key, or --behind-tls-proxy")
	}
	if config != nil {
		return tls.NewListener(l, config), true, nil
	}
	return l, false, nil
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

func fail(w http.ResponseWriter, err error) {
	log.Printf("api: %v", err)
	http.Error(w, "cannot read the database", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, v any) { writeStatus(w, http.StatusOK, v) }

func writeStatus(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		log.Printf("api: %v", err)
		http.Error(w, "cannot write the answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(clean(data)); err != nil {
		log.Printf("api: %v", err)
	}
}

// clean takes out of encoded JSON what hides or reorders text on a page. Such a
// character is either there as it is or, for most control characters, as an
// escape; both can only be inside a string.
func clean(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' || i+1 >= len(data) {
			out = append(out, data[i])
			continue
		}
		switch next := data[i+1]; next {
		case 'b', 'f':
			out = append(out, '?')
			i++
		case 'u':
			if i+6 > len(data) {
				out = append(out, data[i:]...)
				return bytes.Map(printable, out)
			}
			code, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
			r := rune(code)
			switch {
			// What encoding/json escapes for the sake of HTML stays.
			case err != nil || r == '<' || r == '>' || r == '&' || r == '\t' || r == '\n' || r == '\r':
				out = append(out, data[i:i+6]...)
			case printable(r) != r:
				out = append(out, '?')
			default:
				out = append(out, data[i:i+6]...)
			}
			i += 5
		default:
			out = append(out, '\\', next)
			i++
		}
	}
	return bytes.Map(printable, out)
}

// printable replaces characters that reorder or hide text on a page.
func printable(r rune) rune {
	if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
		return '?'
	}
	return r
}
