package fetch

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// MaxPages is the most pages one list may have.
const MaxPages = 10_000

// Pages guards a loop over the pages of a list.
type Pages struct{ seen map[[32]byte]bool }

// Next is given the token of the next page and says whether to ask for it.
func (p *Pages) Next(token string) error {
	if p.seen == nil {
		p.seen = map[[32]byte]bool{}
	}
	h := sha256.Sum256([]byte(token))
	if p.seen[h] {
		return errors.New("the same page was given twice; the rest of the list was not read")
	}
	p.seen[h] = true
	if len(p.seen) >= MaxPages {
		return fmt.Errorf("the list has more than %d pages; the rest was not read", MaxPages)
	}
	return nil
}

// Gaps collects what could not be read, and tells a missing permission once
// instead of once for each resource. It may be used by several goroutines.
type Gaps struct {
	// Prefix starts every line, for example "aws".
	Prefix string

	mu     sync.Mutex
	groups map[gap][]string
}

type gap struct{ what, kind, reason string }

// Add records a failure. what is the permission or operation, things the plural
// of what it was asked about ("buckets"), and name the one that failed.
func (g *Gaps) Add(what, things, name string, err error) {
	if err == nil {
		return
	}
	k := gap{what: what, kind: things}
	switch KindOf(err) {
	case Denied:
		k.reason = "was denied"
	case Off:
		k.reason = "is not turned on"
	default:
		k.reason = "failed"
		var e *Error
		if errors.As(err, &e) {
			k.reason += fmt.Sprintf(" (HTTP %d", e.Status)
			if e.Code != "" {
				k.reason += " " + e.Code
			}
			k.reason += ")"
		} else {
			k.reason += " (" + clean(err.Error(), maxMessage) + ")"
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.groups == nil {
		g.groups = map[gap][]string{}
	}
	if !slices.Contains(g.groups[k], name) {
		g.groups[k] = append(g.groups[k], name)
	}
}

// Say records a line as it is.
func (g *Gaps) Say(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.groups == nil {
		g.groups = map[gap][]string{}
	}
	g.groups[gap{what: clean(fmt.Sprintf(format, args...), 2*maxMessage)}] = nil
}

// Warnings returns the lines, sorted.
func (g *Gaps) Warnings() []string {
	const shown = 5
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for k, all := range g.groups {
		line := k.what
		if g.Prefix != "" {
			line = g.Prefix + ": " + line
		}
		if k.reason != "" {
			line += " " + k.reason
		}
		slices.Sort(all)
		switch n := len(all); {
		case n == 1 && all[0] != "":
			line += " for " + clean(all[0], maxMessage)
		case n > shown:
			line += fmt.Sprintf(" for %d %s (%s, …)", n, k.kind, clean(strings.Join(all[:shown], ", "), maxMessage))
		case n > 1:
			line += fmt.Sprintf(" for %d %s (%s)", n, k.kind, clean(strings.Join(all, ", "), maxMessage))
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out
}

// Each calls do for every item, a few at a time. It stops handing out items when
// the context ends and returns once every call has.
func Each[T any](ctx context.Context, atOnce int, items []T, do func(context.Context, T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, item := range items {
		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				do(ctx, item)
			})
			continue
		}
		break
	}
	wg.Wait()
}
