package hub

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	tokenPrefix = "kst_"
	tokenLength = len(tokenPrefix) + 43 // 32 bytes in base64
	maxSourceID = 256
)

// ErrToken is the one answer to a token that is unknown, revoked, expired or
// malformed.
var ErrToken = errors.New("the token is not valid")

// CreateToken makes a token that can push the scans and alerts of one source to
// one workspace. A zero expires means that it does not end. The secret is
// returned once; only its hash is kept.
func (h *Hub) CreateToken(ctx context.Context, workspace, source string, expires time.Time) (string, graph.Token, error) {
	if !ValidWorkspace(workspace) {
		return "", graph.Token{}, fmt.Errorf("%.64q is not a workspace name", workspace)
	}
	if _, ok := parseSource(source); !ok {
		return "", graph.Token{}, fmt.Errorf("the source is written as kind:id, with a kind of %s", strings.Join(model.SourceKinds, ", "))
	}
	now := h.now().UTC().Truncate(time.Second)
	if !expires.IsZero() && !expires.After(now) {
		return "", graph.Token{}, errors.New("the expiry is not in the future")
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	secret := tokenPrefix + randomText(32)
	t := graph.Token{ID: hex.EncodeToString(id), Hash: digest(secret), Workspace: workspace, Source: source, Created: now, Expires: expires.UTC().Truncate(time.Second)}
	if expires.IsZero() {
		t.Expires = time.Time{}
	}
	if err := h.store.CreateToken(ctx, t); err != nil {
		return "", graph.Token{}, err
	}
	t.Hash = ""
	return secret, t, nil
}

func parseSource(key string) (model.Source, bool) {
	s, ok := model.ParseSourceKey(key)
	if !ok || len(s.ID) > maxSourceID || sanitize.Text(s.ID, maxSourceID) != s.ID {
		return model.Source{}, false
	}
	return s, true
}

// Tokens lists the tokens, without anything that would let one be used.
func (h *Hub) Tokens(ctx context.Context) ([]graph.Token, error) { return h.store.Tokens(ctx) }

// RevokeToken ends a token at once.
func (h *Hub) RevokeToken(ctx context.Context, id string) error {
	return found(h.store.DeleteToken(ctx, id))
}

// CheckToken returns what a token may write, and records that it was used.
func (h *Hub) CheckToken(ctx context.Context, secret string) (*graph.Token, error) {
	if len(secret) != tokenLength || !strings.HasPrefix(secret, tokenPrefix) {
		return nil, ErrToken
	}
	if _, err := base64.RawURLEncoding.DecodeString(secret[len(tokenPrefix):]); err != nil {
		return nil, ErrToken
	}
	t, err := h.store.TokenByHash(ctx, digest(secret))
	if err != nil {
		return nil, err
	}
	now := h.now()
	if t == nil || !t.Expires.IsZero() && !now.Before(t.Expires) {
		return nil, ErrToken
	}
	if _, ok := parseSource(t.Source); !ok || !ValidWorkspace(t.Workspace) {
		return nil, ErrToken
	}
	// When a token was last used is a note; a database that is busy or full
	// must not turn the token away.
	if err := h.store.TouchToken(ctx, t.ID, now); err != nil {
		h.logf("hub: %s", sanitize.Text(err.Error(), 300))
	}
	t.Hash = ""
	return t, nil
}
