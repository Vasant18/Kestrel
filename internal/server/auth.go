package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const maxLoginBody = 4 << 10

// scope is what a request may see: one workspace, and the user when there is one.
type scope struct {
	workspace string
	user      *hub.User
}

// cookie names the session cookie. The __Host- form can only be set over TLS by
// this host itself, so a neighbouring name can not plant one.
func (s *server) cookie() string {
	if s.secure() {
		return "__Host-kestrel_session"
	}
	return "kestrel_session"
}

func (s *server) sessionCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: s.cookie(), Value: value, Path: "/", MaxAge: age,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

// signedIn returns the user of the session cookie, or answers 401 and returns
// nil. It is only for a hub.
func (s *server) signedIn(w http.ResponseWriter, r *http.Request) (*hub.User, string) {
	if c, err := r.Cookie(s.cookie()); err == nil {
		u, err := s.o.Hub.Session(r.Context(), c.Value)
		if err != nil {
			fail(w, err)
			return nil, ""
		}
		if u != nil {
			return u, c.Value
		}
	}
	http.Error(w, "sign in first", http.StatusUnauthorized)
	return nil, ""
}

// scoped lets a handler run for one workspace the user may read. Everything a
// handler then reads is of that workspace, so an id of another one is not found.
func (s *server) scoped(next func(http.ResponseWriter, *http.Request, scope)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		asked := r.URL.Query().Get("workspace")
		if s.o.Hub == nil {
			if asked != "" && asked != graph.DefaultWorkspace {
				http.Error(w, "there is no such workspace", http.StatusNotFound)
				return
			}
			next(w, r, scope{workspace: graph.DefaultWorkspace})
			return
		}
		u, _ := s.signedIn(w, r)
		if u == nil {
			return
		}
		if asked == "" {
			all, err := s.workspacesOf(r, u)
			if err != nil {
				fail(w, err)
				return
			}
			asked = first(all)
		}
		// The role is asked before anything is looked up, so the answer does not
		// say whether the workspace exists.
		if !u.Role.Allows(asked) {
			http.Error(w, "you may not read this workspace", http.StatusForbidden)
			return
		}
		if len(asked) > 100 {
			http.Error(w, "there is no such workspace", http.StatusNotFound)
			return
		}
		next(w, r, scope{workspace: asked, user: u})
	}
}

func first(workspaces []string) string {
	if len(workspaces) == 0 || slices.Contains(workspaces, graph.DefaultWorkspace) {
		return graph.DefaultWorkspace
	}
	return workspaces[0]
}

// workspacesOf lists what a user may read: a viewer the workspaces named for
// them, an admin every one that holds something or has a token.
func (s *server) workspacesOf(r *http.Request, u *hub.User) ([]string, error) {
	if !u.Role.Admin {
		all := slices.Clone(u.Role.Workspaces)
		slices.Sort(all)
		return slices.Compact(all), nil
	}
	all, err := s.o.Store.Workspaces(r.Context())
	if err != nil {
		return nil, err
	}
	tokens, err := s.o.Hub.Tokens(r.Context())
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		all = append(all, t.Workspace)
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}

type me struct {
	Hub        bool     `json:"hub"`
	User       string   `json:"user,omitempty"`
	Role       string   `json:"role,omitempty"`
	CSRF       string   `json:"csrf,omitempty"`
	Workspaces []string `json:"workspaces"`
	Workspace  string   `json:"workspace"` // shown when none is chosen
}

func (s *server) describe(r *http.Request, u *hub.User, secret string) (me, error) {
	all, err := s.workspacesOf(r, u)
	if err != nil {
		return me{}, err
	}
	return me{Hub: true, User: u.Name, Role: u.Role.Name(), CSRF: hub.CSRFToken(secret),
		Workspaces: orEmpty(all), Workspace: first(all)}, nil
}

func (s *server) me(w http.ResponseWriter, r *http.Request) {
	if s.o.Hub == nil {
		writeJSON(w, me{Workspaces: []string{graph.DefaultWorkspace}, Workspace: graph.DefaultWorkspace})
		return
	}
	u, secret := s.signedIn(w, r)
	if u == nil {
		return
	}
	out, err := s.describe(r, u, secret)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *server) workspaces(w http.ResponseWriter, r *http.Request) {
	all := []string{graph.DefaultWorkspace}
	if s.o.Hub != nil {
		u, _ := s.signedIn(w, r)
		if u == nil {
			return
		}
		var err error
		if all, err = s.workspacesOf(r, u); err != nil {
			fail(w, err)
			return
		}
	}
	p, ok := pageOf(w, r)
	if !ok {
		return
	}
	writeJSON(w, map[string]any{"workspaces": cut(all, p), "total": len(all), "limit": p.limit, "offset": p.offset})
}

// sameOrigin refuses a request a page of another site made. Browsers say where a
// request comes from; other clients send neither header.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// address is who a failed attempt is counted against. Behind a proxy it is the
// last entry of X-Forwarded-For, the one the proxy itself added.
func (s *server) address(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.o.BehindTLSProxy {
		list := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if last, ok := forwarded(strings.TrimSpace(list[len(list)-1])); ok {
			host = last
		}
	}
	// One IPv6 host has a whole /64 to choose from.
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && !ip.Is4In6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return host
}

// forwarded reads one entry of X-Forwarded-For. Some proxies add the port, which
// differs on every connection and is left out.
func forwarded(entry string) (string, bool) {
	if ap, err := netip.ParseAddrPort(entry); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	if inner, ok := strings.CutPrefix(entry, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok && strings.Contains(inner, ":") {
			entry = inner
		}
	}
	ip, err := netip.ParseAddr(entry)
	if err != nil {
		return "", false
	}
	return ip.Unmap().String(), true
}

func isJSON(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "application/json"
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "signing in from another site is not allowed", http.StatusForbidden)
		return
	}
	// A form of another site can not send this type without asking first.
	if !isJSON(r) {
		http.Error(w, "send JSON", http.StatusUnsupportedMediaType)
		return
	}
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		http.Error(w, "send a name and a password", http.StatusBadRequest)
		return
	}
	address, name := s.address(r), strings.ToLower(in.Name)
	name = name[:min(len(name), 64)]
	now := s.now()
	tooMany := func() {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many failed sign-ins; wait a minute", http.StatusTooManyRequests)
	}
	if !s.addresses.Attempt(address, now) {
		tooMany()
		return
	}
	if !s.names.Attempt(name, now) {
		tooMany()
		return
	}
	secret, u, err := s.o.Hub.Login(r.Context(), in.Name, in.Password)
	switch {
	case errors.Is(err, hub.ErrCredentials):
		log.Printf("hub: failed sign-in from %s", sanitize.Text(address, 64))
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	case err != nil:
		s.addresses.Succeeded(address)
		s.names.Succeeded(name)
		if errors.Is(err, hub.ErrBusy) {
			w.Header().Set("Retry-After", "2")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		fail(w, err)
		return
	}
	s.addresses.Succeeded(address)
	s.names.Succeeded(name)
	// The session the browser had is not left behind.
	if old, err := r.Cookie(s.cookie()); err == nil {
		if err := s.o.Hub.Logout(r.Context(), old.Value); err != nil {
			fail(w, err)
			return
		}
	}
	out, err := s.describe(r, &u, secret)
	if err != nil {
		fail(w, err)
		return
	}
	http.SetCookie(w, s.sessionCookie(secret, int(hub.SessionLifetime.Seconds())))
	writeJSON(w, out)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	u, secret := s.signedIn(w, r)
	if u == nil {
		return
	}
	given := r.Header.Get("X-CSRF-Token")
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(given), []byte(hub.CSRFToken(secret))) != 1 {
		http.Error(w, "the request did not come from the dashboard; reload the page", http.StatusForbidden)
		return
	}
	if err := s.o.Hub.Logout(r.Context(), secret); err != nil {
		fail(w, err)
		return
	}
	http.SetCookie(w, s.sessionCookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}
