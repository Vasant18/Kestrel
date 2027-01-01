package hub

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/Kestrel/internal/graph"
)

const (
	passwordRounds    = 600_000
	maxPasswordRounds = 5_000_000 // a stored hash may not cost more than this
	saltSize          = 16
	keySize           = 32
	minPassword       = 12   // characters
	maxPassword       = 1024 // bytes

	// SessionLifetime is how long a sign-in lasts.
	SessionLifetime = 12 * time.Hour
	maxSessions     = 20 // of one user

	maxViewerWorkspaces = 100
)

var (
	// ErrCredentials is the one answer to a wrong name and to a wrong password.
	ErrCredentials = errors.New("wrong name or password")
	// ErrBusy asks the caller to try again shortly.
	ErrBusy = errors.New("busy; try again shortly")
	// ErrNotFound is returned when a named user or token does not exist.
	ErrNotFound = errors.New("there is no such user or token")

	userName      = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)
	workspaceName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// ValidWorkspace reports whether a name can be a workspace of a hub: lower case
// letters, digits, ".", "_" and "-", at most 63, not starting with a mark.
func ValidWorkspace(name string) bool { return workspaceName.MatchString(name) }

// Role says what a user may read. In the database it is "admin", or "viewer:"
// followed by the workspaces, separated by commas. Neither mark can be in a
// workspace name, and anything that does not have this form gives no access.
type Role struct {
	Admin      bool
	Workspaces []string // of a viewer
}

// ParseRole reads the form String writes.
func ParseRole(s string) (Role, error) {
	if s == "admin" {
		return Role{Admin: true}, nil
	}
	list, ok := strings.CutPrefix(s, "viewer:")
	if !ok {
		return Role{}, errors.New("a role is admin or viewer")
	}
	r := Role{Workspaces: strings.Split(list, ",")}
	return r, r.check()
}

func (r Role) check() error {
	if r.Admin {
		if len(r.Workspaces) > 0 {
			return errors.New("an admin reads every workspace; name none")
		}
		return nil
	}
	if len(r.Workspaces) == 0 || len(r.Workspaces) > maxViewerWorkspaces {
		return fmt.Errorf("a viewer needs from 1 to %d workspaces", maxViewerWorkspaces)
	}
	for _, w := range r.Workspaces {
		if !ValidWorkspace(w) {
			return fmt.Errorf("%.64q is not a workspace name", w)
		}
	}
	return nil
}

func (r Role) String() string {
	if r.Admin {
		return "admin"
	}
	return "viewer:" + strings.Join(r.Workspaces, ",")
}

// Name is "admin" or "viewer".
func (r Role) Name() string {
	if r.Admin {
		return "admin"
	}
	return "viewer"
}

// Allows reports whether the role may read a workspace.
func (r Role) Allows(workspace string) bool {
	return r.Admin || slices.Contains(r.Workspaces, workspace)
}

// User is an account without its password.
type User struct {
	Name    string
	Role    Role
	Created time.Time
}

func hashPassword(password string, rounds int) (string, error) {
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt) // it does not fail
	key, err := pbkdf2.Key(sha256.New, password, salt, rounds, keySize)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", rounds, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// noUser is hashed against when there is no user, so that the answer takes as
// long as for a wrong password. Its key matches no password.
var noUser = fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordRounds,
	base64.RawStdEncoding.EncodeToString(make([]byte, saltSize)),
	base64.RawStdEncoding.EncodeToString(make([]byte, keySize)))

func verifyPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	rounds, err := strconv.Atoi(parts[1])
	if err != nil || rounds < passwordRounds || rounds > maxPasswordRounds {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) != saltSize || len(want) != keySize {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rounds, keySize)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// CheckPassword says why a password cannot be used, or nil.
func CheckPassword(password string) error {
	switch {
	case !utf8.ValidString(password):
		return errors.New("the password is not text")
	case utf8.RuneCountInString(password) < minPassword:
		return fmt.Errorf("the password needs at least %d characters", minPassword)
	case len(password) > maxPassword:
		return fmt.Errorf("the password may have at most %d bytes", maxPassword)
	}
	return nil
}

// AddUser makes an account. It returns graph.ErrExists when the name is taken.
func (h *Hub) AddUser(ctx context.Context, name, password string, role Role) error {
	if !userName.MatchString(name) {
		return errors.New("a user name has lower case letters, digits, '.', '_', '-' and '@', at most 64")
	}
	if err := role.check(); err != nil {
		return err
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	hash, err := hashPassword(password, passwordRounds)
	if err != nil {
		return err
	}
	return h.store.CreateUser(ctx, graph.User{Name: name, PasswordHash: hash, Role: role.String(), Created: h.now()})
}

// SetPassword changes a password and ends the user's sessions.
func (h *Hub) SetPassword(ctx context.Context, name, password string) error {
	if err := CheckPassword(password); err != nil {
		return err
	}
	hash, err := hashPassword(password, passwordRounds)
	if err != nil {
		return err
	}
	return found(h.store.SetPassword(ctx, name, hash))
}

func (h *Hub) SetRole(ctx context.Context, name string, role Role) error {
	if err := role.check(); err != nil {
		return err
	}
	return found(h.store.SetRole(ctx, name, role.String()))
}

func (h *Hub) RemoveUser(ctx context.Context, name string) error {
	return found(h.store.DeleteUser(ctx, name))
}

func found(ok bool, err error) error {
	if err == nil && !ok {
		err = ErrNotFound
	}
	return err
}

// Users lists the accounts. A role that cannot be read is shown as a viewer of
// nothing, which is what it gives.
func (h *Hub) Users(ctx context.Context) ([]User, error) {
	all, err := h.store.Users(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]User, len(all))
	for i, u := range all {
		role, err := ParseRole(u.Role)
		if err != nil {
			role = Role{}
		}
		out[i] = User{Name: u.Name, Role: role, Created: u.Created}
	}
	return out, nil
}

// Login checks a password and starts a session. The secret it returns is what the
// browser keeps; the database keeps only its hash.
func (h *Hub) Login(ctx context.Context, name, password string) (string, User, error) {
	select {
	case h.hashing <- struct{}{}:
		defer func() { <-h.hashing }()
	case <-ctx.Done():
		return "", User{}, ErrBusy
	}
	if len(password) > maxPassword {
		return "", User{}, ErrCredentials
	}
	var u *graph.User
	if userName.MatchString(name) {
		var err error
		if u, err = h.store.UserByName(ctx, name); err != nil {
			return "", User{}, err
		}
	}
	stored := noUser
	if u != nil {
		stored = u.PasswordHash
	}
	if !verifyPassword(stored, password) || u == nil {
		return "", User{}, ErrCredentials
	}
	role, err := ParseRole(u.Role)
	if err != nil {
		return "", User{}, ErrCredentials
	}
	secret := randomText(32)
	now := h.now()
	if err := h.store.CreateSession(ctx, digest(secret), u, now, now.Add(SessionLifetime), maxSessions); err != nil {
		return "", User{}, err
	}
	return secret, User{Name: u.Name, Role: role, Created: u.Created}, nil
}

// Session returns the user a session secret belongs to, or nil when it has
// ended or never was.
func (h *Hub) Session(ctx context.Context, secret string) (*User, error) {
	if secret == "" || len(secret) > 100 {
		return nil, nil
	}
	u, err := h.store.SessionUser(ctx, digest(secret), h.now())
	if err != nil || u == nil {
		return nil, err
	}
	role, err := ParseRole(u.Role)
	if err != nil {
		return nil, nil
	}
	return &User{Name: u.Name, Role: role}, nil
}

// Logout ends a session.
func (h *Hub) Logout(ctx context.Context, secret string) error {
	return h.store.DeleteSession(ctx, digest(secret))
}

// CSRFToken is what a page must send along with a request that changes
// something. It follows from the session secret, which another site can not read,
// so nothing more has to be stored.
func CSRFToken(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("kestrel csrf"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func randomText(bytes int) string {
	b := make([]byte, bytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
