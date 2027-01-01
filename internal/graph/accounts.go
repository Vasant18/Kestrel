package graph

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The hub keeps its accounts here. Passwords, session secrets and tokens reach
// this file only as hashes; internal/hub makes and checks them.

// ErrExists is returned when a name or a token id is already taken.
var ErrExists = errors.New("it already exists")

// User is one account of a hub.
type User struct {
	Name         string
	PasswordHash string
	// Role is "admin", or "viewer:" and the workspaces the viewer may read; see
	// internal/hub.
	Role    string
	Created time.Time
}

// Token lets one source push to one workspace.
type Token struct {
	ID        string
	Hash      string
	Workspace string
	Source    string // source key
	Created   time.Time
	Expires   time.Time // zero: never
	LastUsed  time.Time // zero: never
}

// The tokens table has no column for the expiry. created_at holds the time of
// creation, and for a token that expires a slash and the expiry after it, which
// is how ISO 8601 writes an interval: "2026-01-01T00:00:00Z/2027-01-01T00:00:00Z".

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func parseStamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}

func lifetime(created, expires time.Time) string {
	if expires.IsZero() {
		return stamp(created)
	}
	return stamp(created) + "/" + stamp(expires)
}

func parseLifetime(s string) (created, expires time.Time, err error) {
	from, to, ends := strings.Cut(s, "/")
	if created, err = time.Parse(time.RFC3339, from); err != nil {
		return created, expires, err
	}
	if ends {
		// An expiry that cannot be read must not become "never".
		expires, err = time.Parse(time.RFC3339, to)
	}
	return created, expires, err
}

// CreateUser adds a user, and returns ErrExists when the name is taken.
func (s *Store) CreateUser(ctx context.Context, u User) error {
	n, err := s.changed(ctx, "INSERT OR IGNORE INTO users (name, password, role, created_at) VALUES (?, ?, ?, ?)",
		u.Name, u.PasswordHash, u.Role, stamp(u.Created))
	if err != nil {
		return fmt.Errorf("store: adding the user: %w", err)
	}
	if n == 0 {
		return ErrExists
	}
	return nil
}

// UserByName returns nil and no error when there is no such user.
func (s *Store) UserByName(ctx context.Context, name string) (*User, error) {
	var u User
	var created string
	err := s.read(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT name, password, role, created_at FROM users WHERE name = ?", name).
			Scan(&u.Name, &u.PasswordHash, &u.Role, &created)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err == nil {
		u.Created, err = parseStamp(created)
	}
	if err != nil {
		return nil, fmt.Errorf("store: reading the user: %w", err)
	}
	return &u, nil
}

// Users lists the users by name, without their password hashes.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	var out []User
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT name, role, created_at FROM users ORDER BY name")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u User
			var created string
			if err := rows.Scan(&u.Name, &u.Role, &created); err != nil {
				return err
			}
			if u.Created, err = parseStamp(created); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading the users: %w", err)
	}
	return out, nil
}

// SetPassword changes a password and ends every session of the user. It reports
// whether the user exists.
func (s *Store) SetPassword(ctx context.Context, name, hash string) (bool, error) {
	var n int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE users SET password = ? WHERE name = ?", hash, name)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user = ?", name)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: changing the password: %w", err)
	}
	return n > 0, nil
}

// SetRole reports whether the user exists. Sessions read the role on every
// request, so the change is in force at once.
func (s *Store) SetRole(ctx context.Context, name, role string) (bool, error) {
	n, err := s.changed(ctx, "UPDATE users SET role = ? WHERE name = ?", role, name)
	if err != nil {
		return false, fmt.Errorf("store: changing the role: %w", err)
	}
	return n > 0, nil
}

// DeleteUser removes a user and, through the foreign key, their sessions.
func (s *Store) DeleteUser(ctx context.Context, name string) (bool, error) {
	n, err := s.changed(ctx, "DELETE FROM users WHERE name = ?", name)
	if err != nil {
		return false, fmt.Errorf("store: removing the user: %w", err)
	}
	return n > 0, nil
}

// CreateSession records a session, provided the user's password is still the one
// that was checked: a password change during a sign-in must not leave that
// sign-in alive. Ended sessions are dropped, and of this user all but the newest
// keep, the new one included.
func (s *Store) CreateSession(ctx context.Context, hash string, u *User, now, expires time.Time, keep int) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", stamp(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user = ? AND hash NOT IN
			(SELECT hash FROM sessions WHERE user = ? ORDER BY expires_at DESC, rowid DESC LIMIT ?)`,
			u.Name, u.Name, max(keep-1, 0)); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO sessions (hash, user, expires_at)
			SELECT ?, name, ? FROM users WHERE name = ? AND password = ?`, hash, stamp(expires), u.Name, u.PasswordHash)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			err = errors.New("the password was changed")
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("store: starting the session: %w", err)
	}
	return nil
}

// SessionUser returns the user of a session that has not expired, or nil.
func (s *Store) SessionUser(ctx context.Context, hash string, now time.Time) (*User, error) {
	var u User
	err := s.read(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT u.name, u.role FROM sessions s JOIN users u ON u.name = s.user
			WHERE s.hash = ? AND s.expires_at > ?`, hash, stamp(now)).Scan(&u.Name, &u.Role)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: reading the session: %w", err)
	}
	return &u, nil
}

func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	if _, err := s.changed(ctx, "DELETE FROM sessions WHERE hash = ?", hash); err != nil {
		return fmt.Errorf("store: ending the session: %w", err)
	}
	return nil
}

// CreateToken records a token.
func (s *Store) CreateToken(ctx context.Context, t Token) error {
	n, err := s.changed(ctx, "INSERT OR IGNORE INTO tokens (id, hash, workspace, source, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?)",
		t.ID, t.Hash, t.Workspace, t.Source, lifetime(t.Created, t.Expires), stamp(t.LastUsed))
	if err != nil {
		return fmt.Errorf("store: adding the token: %w", err)
	}
	if n == 0 {
		return ErrExists
	}
	return nil
}

const tokenColumns = "SELECT id, hash, workspace, source, created_at, last_used_at FROM tokens"

func scanToken(row interface{ Scan(...any) error }) (Token, error) {
	var t Token
	var created, used string
	if err := row.Scan(&t.ID, &t.Hash, &t.Workspace, &t.Source, &created, &used); err != nil {
		return t, err
	}
	var err error
	if t.Created, t.Expires, err = parseLifetime(created); err != nil {
		return t, err
	}
	t.LastUsed, err = parseStamp(used)
	return t, err
}

// TokenByHash returns nil and no error when there is no such token. It does not
// look at the expiry.
func (s *Store) TokenByHash(ctx context.Context, hash string) (*Token, error) {
	var t Token
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		t, err = scanToken(tx.QueryRowContext(ctx, tokenColumns+" WHERE hash = ?", hash))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: reading the token: %w", err)
	}
	return &t, nil
}

// Tokens lists the tokens by workspace and source, without their hashes.
func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	var out []Token
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, tokenColumns+" ORDER BY workspace, source, created_at, id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanToken(rows)
			if err != nil {
				return err
			}
			t.Hash = ""
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading the tokens: %w", err)
	}
	return out, nil
}

// TouchToken records when a token was used. The time is only a note, so it does
// not wait: while another write is under way it is left out.
func (s *Store) TouchToken(ctx context.Context, id string, at time.Time) error {
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	default:
		return nil
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE tokens SET last_used_at = ? WHERE id = ?", stamp(at), id)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: recording the use of a token: %w", err)
	}
	return nil
}

func (s *Store) DeleteToken(ctx context.Context, id string) (bool, error) {
	n, err := s.changed(ctx, "DELETE FROM tokens WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("store: revoking the token: %w", err)
	}
	return n > 0, nil
}

// changed runs one statement in a transaction and returns how many rows it
// changed.
func (s *Store) changed(ctx context.Context, query string, args ...any) (n int64, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}
