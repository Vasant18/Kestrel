// Package activity judges cloud and cluster audit events against the event
// rules and raises alerts.
//
// Everything in an event was written by whoever made the call, so it is bounded
// before it is kept, and the memory of what was seen has a fixed size.
package activity

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	// One rule raises at most this many alerts a minute for one actor.
	maxPerWindow = 20
	rateWindow   = time.Minute

	maxSeen    = 100_000 // events that matched a rule, remembered by id
	maxActors  = 5_000   // rule and actor pairs being counted or held quiet
	maxCount   = 1_000   // largest count of a rule
	maxField   = 1_024   // bytes kept of one field of an event
	clockSkew  = 5 * time.Minute
	lateEvents = 30 * time.Minute // a count is kept this long past its window
)

// Stats counts what became of the events.
type Stats struct {
	Events     int // read
	Alerts     int // raised
	Duplicates int // already seen, by id
	Counted    int // matched a rule that had just raised its alert for the actor
	Limited    int // over the alerts a minute of one rule and actor
	TooOld     int // from before the time that was asked for
	Forgotten  int // too old to be told from one handled before; not judged
	Dropped    int // alerts given up on because too many waited
}

type rate struct {
	since time.Time
	n     int
}

// engine applies the rules to one event after another. It is not safe for use
// from more than one goroutine.
type engine struct {
	rules  []rules.ActivityRule
	source string // source key put on alerts; "" to work it out from the event
	now    func() time.Time

	memory memory
	rates  map[string]rate
	graph  *index
	stats  Stats
}

func newEngine(set *rules.Set, source string, now func() time.Time) *engine {
	return &engine{
		rules: set.Activity, source: source, now: now,
		memory: newMemory(), rates: map[string]rate{},
	}
}

// handle returns the alerts that one event raises.
func (e *engine) handle(ev model.ActivityEvent) []model.EnrichedAlert {
	e.stats.Events++
	var matched []*rules.ActivityRule
	for i := range e.rules {
		if e.rules[i].Matches(&ev) {
			matched = append(matched, &e.rules[i])
		}
	}
	// Only what matched is remembered, so a busy log does not push out what
	// matters.
	if len(matched) == 0 {
		return nil
	}
	now := e.now()
	at := ev.Time
	if at.IsZero() || at.After(now.Add(clockSkew)) {
		at = now
	}
	id := eventKey(ev)
	if _, ok := e.memory.Seen[id]; ok {
		e.stats.Duplicates++
		return nil
	}
	// When more was seen than can be remembered, an event this old may have
	// been handled. It is left out and counted, not raised twice.
	if at.UnixMilli() <= e.memory.Horizon {
		e.stats.Forgotten++
		return nil
	}
	e.memory.see(id, at)

	// The alert shows the event as it was, but no field without a limit.
	kept := bounded(ev)
	// The same name in two accounts is two actors.
	actor := hash(ev.Account + "\x00" + cmp.Or(ev.Actor, ev.SourceAddress, "unknown"))
	var out []model.EnrichedAlert
	for _, r := range matched {
		key := r.ID + "/" + actor
		count := 0
		if r.Count > 0 {
			window := time.Duration(r.WithinMinutes) * time.Minute
			var fired, quiet bool
			if fired, quiet = e.memory.count(key, at, min(r.Count, maxCount), window); quiet {
				e.stats.Counted++
			}
			if !fired {
				continue
			}
			count = min(r.Count, maxCount)
		}
		if !e.allow(key, now) {
			e.stats.Limited++
			continue
		}
		copied := kept
		out = append(out, model.EnrichedAlert{
			RuleID:      r.ID,
			Severity:    r.Severity,
			Message:     message(r, &kept, count),
			Event:       model.RuntimeEvent{Timestamp: kept.Time},
			Activity:    &copied,
			Source:      e.sourceOf(&kept),
			BlastRadius: e.graph.radius(&ev),
		})
		e.stats.Alerts++
	}
	return out
}

// allow holds one rule and actor to maxPerWindow alerts a minute.
func (e *engine) allow(key string, now time.Time) bool {
	r, ok := e.rates[key]
	if !ok || now.Sub(r.since) >= rateWindow || now.Before(r.since) {
		if !ok && len(e.rates) >= maxActors {
			evict(e.rates, func(r rate) int64 { return r.since.UnixNano() })
		}
		r = rate{since: now}
	}
	r.n++
	e.rates[key] = r
	return r.n <= maxPerWindow
}

func (e *engine) sourceOf(ev *model.ActivityEvent) string {
	if e.source != "" || ev.Account == "" {
		return e.source
	}
	return ev.Provider + ":" + ev.Account
}

// message says who did what. With a count it says how often.
func message(r *rules.ActivityRule, ev *model.ActivityEvent, count int) string {
	var b strings.Builder
	b.WriteString(sanitize.Text(r.Title, 200))
	b.WriteString(": ")
	actor := sanitize.Text(cmp.Or(ev.Actor, "an actor the log does not name"), 200)
	action := sanitize.Text(ev.Action, 200)
	if count > 0 {
		b.WriteString(strconv.Itoa(count) + " matching calls by " + actor + " within " +
			strconv.Itoa(r.WithinMinutes) + " minutes, among them " + action)
	} else {
		b.WriteString(actor + " called " + action)
	}
	if ev.Target != "" {
		b.WriteString(" on " + sanitize.Text(ev.Target, 200))
	}
	if ev.Succeeded != nil && !*ev.Succeeded {
		b.WriteString(" (the call failed)")
	}
	return b.String()
}

// eventKey identifies an event across overlapping reads. An event without an id
// is told apart by what it says.
func eventKey(ev model.ActivityEvent) string {
	parts := []string{ev.Provider, ev.Account, ev.ID}
	if ev.ID == "" {
		parts = append(parts, ev.Region, ev.Action, ev.Actor, ev.Target, ev.SourceAddress,
			ev.UserAgent, ev.Time.UTC().Format(time.RFC3339Nano), fmt.Sprint(ev.Succeeded != nil && *ev.Succeeded))
	}
	return hash(strings.Join(parts, "\x00"))
}

// hash is a bounded stand-in for text of any length.
func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:12])
}

// bounded cuts every field to maxField bytes.
func bounded(ev model.ActivityEvent) model.ActivityEvent {
	for _, f := range []*string{&ev.ID, &ev.Provider, &ev.Account, &ev.Region, &ev.Action, &ev.Actor,
		&ev.ActorKind, &ev.SourceAddress, &ev.UserAgent, &ev.Target} {
		if len(*f) > maxField {
			cut := maxField
			for cut > 0 && !utf8.RuneStart((*f)[cut]) {
				cut--
			}
			*f = (*f)[:cut] + "..."
		}
	}
	for _, f := range []**bool{&ev.Succeeded, &ev.MFA, &ev.Root, &ev.Anonymous} {
		if *f != nil {
			v := **f
			*f = &v
		}
	}
	return ev
}

// sorted orders events by when they happened, so that a count does not depend on
// the order in which a log gives them.
func sorted(events []model.ActivityEvent) []model.ActivityEvent {
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b model.ActivityEvent) int { return a.Time.Compare(b.Time) })
	return events
}
