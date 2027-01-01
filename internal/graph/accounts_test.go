package graph

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func accountStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUsersAndSessions(t *testing.T) {
	ctx := context.Background()
	s := accountStore(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	ann := User{Name: "ann", PasswordHash: "h1", Role: "admin", Created: now}
	if err := s.CreateUser(ctx, ann); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, User{Name: "ann", PasswordHash: "other", Role: "viewer:x", Created: now}); !errors.Is(err, ErrExists) {
		t.Fatalf("second user of the name: %v", err)
	}
	if u, err := s.UserByName(ctx, "ann"); err != nil || u == nil || *u != ann {
		t.Fatalf("user = %+v, %v", u, err)
	}
	if u, err := s.UserByName(ctx, "nobody"); err != nil || u != nil {
		t.Fatalf("unknown user = %+v, %v", u, err)
	}

	session := func(hash string, expires time.Time) {
		t.Helper()
		if err := s.CreateSession(ctx, hash, &ann, now, expires, 3); err != nil {
			t.Fatal(err)
		}
	}
	alive := func(hash string, at time.Time) bool {
		t.Helper()
		u, err := s.SessionUser(ctx, hash, at)
		if err != nil {
			t.Fatal(err)
		}
		return u != nil
	}
	session("a", now.Add(time.Hour))
	if !alive("a", now) || !alive("a", now.Add(59*time.Minute)) {
		t.Fatal("a new session is not alive")
	}
	if alive("a", now.Add(time.Hour)) || alive("a", now.Add(2*time.Hour)) {
		t.Fatal("an expired session is alive")
	}
	// Only the newest three are kept.
	session("b", now.Add(2*time.Hour))
	session("c", now.Add(3*time.Hour))
	session("d", now.Add(4*time.Hour))
	if alive("a", now) || !alive("b", now) || !alive("d", now) {
		t.Fatal("the oldest session was not the one dropped")
	}
	if err := s.DeleteSession(ctx, "b"); err != nil || alive("b", now) {
		t.Fatalf("a deleted session: %v", err)
	}

	if ok, err := s.SetPassword(ctx, "ann", "h2"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if alive("c", now) || alive("d", now) {
		t.Fatal("sessions outlived a password change")
	}
	// A sign-in that checked the old password may not start a session now.
	if err := s.CreateSession(ctx, "late", &ann, now, now.Add(time.Hour), 3); err == nil || alive("late", now) {
		t.Fatalf("a session for the old password: %v", err)
	}

	ann.PasswordHash = "h2"
	session("e", now.Add(time.Hour))
	if ok, err := s.SetRole(ctx, "ann", "viewer:team"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if u, _ := s.SessionUser(ctx, "e", now); u == nil || u.Role != "viewer:team" {
		t.Fatalf("role of the session = %+v", u)
	}
	if list, err := s.Users(ctx); err != nil || len(list) != 1 || list[0].PasswordHash != "" {
		t.Fatalf("users = %+v, %v", list, err)
	}
	if ok, err := s.DeleteUser(ctx, "ann"); err != nil || !ok || alive("e", now) {
		t.Fatalf("removing the user: %v %v", ok, err)
	}
	for name, got := range map[string]func() (bool, error){
		"password": func() (bool, error) { return s.SetPassword(ctx, "ann", "h") },
		"role":     func() (bool, error) { return s.SetRole(ctx, "ann", "admin") },
		"delete":   func() (bool, error) { return s.DeleteUser(ctx, "ann") },
	} {
		if ok, err := got(); ok || err != nil {
			t.Errorf("%s of a missing user = %v, %v", name, ok, err)
		}
	}
}

func TestTokens(t *testing.T) {
	ctx := context.Background()
	s := accountStore(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	forever := Token{ID: "1", Hash: "aa", Workspace: "default", Source: "aws:111122223333", Created: now}
	ending := Token{ID: "2", Hash: "bb", Workspace: "team", Source: "docker:h", Created: now, Expires: now.Add(24 * time.Hour)}
	for _, token := range []Token{forever, ending} {
		if err := s.CreateToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	for _, taken := range []Token{{ID: "1", Hash: "cc", Created: now}, {ID: "3", Hash: "aa", Created: now}} {
		if err := s.CreateToken(ctx, taken); !errors.Is(err, ErrExists) {
			t.Errorf("token %s/%s: %v", taken.ID, taken.Hash, err)
		}
	}
	for _, want := range []Token{forever, ending} {
		got, err := s.TokenByHash(ctx, want.Hash)
		if err != nil || got == nil || *got != want {
			t.Errorf("token = %+v, %v; want %+v", got, err, want)
		}
	}
	if got, err := s.TokenByHash(ctx, "none"); got != nil || err != nil {
		t.Fatal(got, err)
	}
	if err := s.TouchToken(ctx, "2", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := s.Tokens(ctx)
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	if list[0].Hash != "" || list[1].Hash != "" || !list[1].LastUsed.Equal(now.Add(time.Minute)) || !list[0].LastUsed.IsZero() {
		t.Errorf("tokens = %+v", list)
	}
	if ok, err := s.DeleteToken(ctx, "1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, _ := s.TokenByHash(ctx, "aa"); got != nil {
		t.Error("a revoked token is still found")
	}
	// An expiry that cannot be read is an error, not a token without end.
	if _, err := s.db.Exec("UPDATE tokens SET created_at = ? WHERE id = '2'", "2026-03-01T12:00:00Z/soon"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.TokenByHash(ctx, "bb"); err == nil || got != nil {
		t.Errorf("a token with a broken expiry = %+v, %v", got, err)
	}
}
