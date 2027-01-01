package activity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	DefaultEvery = 5 * time.Minute
	// DefaultOverlap is how late an event may become readable and still be met:
	// Azure documents up to 20 minutes, CloudTrail about 5 and no guarantee.
	DefaultOverlap  = 30 * time.Minute
	defaultLookback = time.Hour // of the first read
	defaultMaxHold  = 6 * time.Hour
	sendTimeout     = 15 * time.Second
)

// Store is what watching needs from storage.
type Store interface {
	// Latest returns the newest scans, merged. A zero time means there are none.
	Latest(ctx context.Context) (takenAt time.Time, nodes []model.Node, edges []model.Edge, err error)
	SaveAlert(ctx context.Context, alert model.EnrichedAlert) error
}

// Options say what to read and where alerts go. Rules and Read are needed.
type Options struct {
	Rules *rules.Set
	// Read returns the events since a time, and as warnings what it could not
	// read. An error means nothing can be relied on.
	Read func(ctx context.Context, since time.Time) ([]model.ActivityEvent, []string, error)
	// Load and Save keep how far the log has been read, with what was seen, as
	// one text. Without them every start reads the last Lookback again.
	Load func(ctx context.Context) (string, error)
	Save func(ctx context.Context, state string) error

	Every    time.Duration // between reads; DefaultEvery
	Overlap  time.Duration // read again before the cursor; DefaultOverlap
	Lookback time.Duration // of the first read; one hour
	// MaxHold is how long the cursor waits for a part of the log that keeps
	// failing before it moves on and says what it skipped; six hours.
	MaxHold time.Duration
	Once    bool // read once and return

	Store     Store // may be nil: no blast radius, alerts not saved
	Notifiers []model.Notifier
	Source    string    // source key put on alerts
	Log       io.Writer // warnings and failures; may be nil
	Now       func() time.Time
}

// Result is what became of a run.
type Result struct {
	Stats
	Reads    int
	Warnings []string // of the last read
	// Incomplete is set when any read could not see everything.
	Incomplete bool
}

// Run reads the audit log and raises alerts until ctx is done, or once. The
// cursor never moves past a read that failed.
//
// With Once every failure is returned. Without it a failure of the first read is
// returned, because it is most likely the sign-in or a permission, and later
// ones are logged and tried again.
func Run(ctx context.Context, o Options) (Result, error) {
	var result Result
	if o.Read == nil {
		return result, errors.New("activity: there is nothing to read from")
	}
	w, err := newWatcher(ctx, &o)
	if err != nil {
		return result, err
	}

	for first := true; ; first = false {
		err := w.poll(ctx, &result)
		result.Stats = w.engine.stats
		if ctx.Err() != nil {
			// Stopping a watch is its normal end; one read that was cut
			// short is not done.
			if o.Once {
				return result, ctx.Err()
			}
			return result, nil
		}
		if o.Once {
			return result, err
		}
		if err != nil {
			if first && result.Reads == 0 {
				return result, err
			}
			w.log("%v; the next try is in %s", err, o.Every)
		}
		select {
		case <-ctx.Done():
			return result, nil
		case <-time.After(o.Every):
		}
	}
}

// newWatcher fills in what the options leave out and loads the saved state.
func newWatcher(ctx context.Context, o *Options) (*watcher, error) {
	if o.Rules == nil || len(o.Rules.Activity) == 0 {
		return nil, errors.New("activity: there are no activity_rules, so there is nothing to report")
	}
	if o.Every <= 0 {
		o.Every = DefaultEvery
	}
	if o.Overlap <= 0 {
		o.Overlap = DefaultOverlap
	}
	if o.Lookback <= 0 {
		o.Lookback = defaultLookback
	}
	if o.MaxHold <= 0 {
		o.MaxHold = defaultMaxHold
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.Now == nil {
		o.Now = time.Now
	}

	w := &watcher{o: *o, engine: newEngine(o.Rules, o.Source, o.Now)}
	for _, r := range o.Rules.Activity {
		w.window = max(w.window, time.Duration(r.WithinMinutes)*time.Minute)
	}
	if o.Load != nil {
		text, err := o.Load(ctx)
		if err != nil {
			return nil, fmt.Errorf("activity: reading the cursor: %w", err)
		}
		m, err := readMemory(text)
		if err != nil {
			w.log("%v; starting again", err)
		}
		w.engine.memory = m
	}
	w.destinations = destinations(&w.o)
	return w, nil
}

// save keeps the state, also while shutting down, or the next run repeats the
// alerts.
func (w *watcher) save(ctx context.Context) error {
	if w.o.Save == nil {
		return nil
	}
	text, err := w.engine.memory.encode()
	if err == nil {
		err = w.o.Save(context.WithoutCancel(ctx), text)
	}
	if err != nil {
		return fmt.Errorf("activity: saving the cursor: %w", err)
	}
	return nil
}

func (w *watcher) logLimited() {
	if n := w.engine.stats.Limited; n > w.limited {
		w.log("%d alerts over %d a minute for one rule and actor were counted and not reported", n-w.limited, maxPerWindow)
		w.limited = n
	}
}

// reportLost logs what was not judged since it was last called, and reports
// whether there was any.
func (w *watcher) reportLost() (lost bool) {
	if m := &w.engine.memory; m.evictions > w.evictions {
		w.evictions = m.evictions
		w.log("more events matched the rules than can be remembered (%d); from now on one from %s or before is not judged again",
			maxSeen, time.UnixMilli(m.Horizon).UTC().Format(time.RFC3339))
	}
	if n := w.engine.stats.Forgotten; n > w.forgotten {
		w.log("%d events could not be told from ones handled before, being too old to be remembered, and were not judged", n-w.forgotten)
		w.forgotten, lost = n, true
	}
	if n := w.engine.stats.TooOld; n > w.tooOld {
		w.log("%d events from well before the time that was asked for were not judged", n-w.tooOld)
		w.tooOld, lost = n, true
	}
	return lost
}

type watcher struct {
	o            Options
	engine       *engine
	destinations []*destination
	window       time.Duration // longest window of a count
	taken        time.Time     // of the scans the index was made from
	logged       string        // warnings of the read before
	changed      bool          // there is something to save besides the cursor
	// What has been logged already.
	limited, tooOld, forgotten, evictions int
}

func (w *watcher) log(format string, args ...any) {
	fmt.Fprintf(w.o.Log, "kestrel: %s\n", sanitize.Text(fmt.Sprintf(format, args...), 1000))
}

// refresh loads the newest scans when they have changed. Without them alerts are
// still raised.
func (w *watcher) refresh(ctx context.Context) {
	if w.o.Store == nil {
		return
	}
	taken, nodes, edges, err := w.o.Store.Latest(ctx)
	switch {
	case err != nil:
		w.log("the last scan cannot be read, so alerts may lack a blast radius: %v", err)
	case taken.IsZero():
		w.engine.graph = nil
	case w.engine.graph == nil || !taken.Equal(w.taken):
		w.engine.graph, w.taken = newIndex(nodes, edges), taken
	}
}

// poll reads the log once and moves the cursor if the read allows it.
func (w *watcher) poll(ctx context.Context, result *Result) error {
	now := w.o.Now().UTC()
	m := &w.engine.memory
	// What still waits is sent first, also when the log cannot be read.
	if len(m.Pending) > 0 {
		w.changed = false
		w.queue(ctx, nil)
		if w.changed {
			if err := w.save(ctx); err != nil {
				return err
			}
		}
	}
	if m.At.After(now) {
		m.At = now // the clock went back
	}
	since := now.Add(-max(w.o.Lookback, w.o.Overlap))
	if !m.At.IsZero() {
		since = m.At.Add(-w.o.Overlap)
	}

	events, warnings, err := w.o.Read(ctx, since)
	if err != nil {
		result.Incomplete = true
		return fmt.Errorf("activity: reading the audit log: %w", err)
	}
	result.Reads++
	w.refresh(ctx)

	var alerts []model.EnrichedAlert
	for _, ev := range sorted(events) {
		// An event this old was either handled or is outside what is asked
		// for, and nothing remembers which.
		if !ev.Time.IsZero() && ev.Time.Before(since.Add(-clockSkew)) {
			w.engine.stats.TooOld++
			continue
		}
		alerts = append(alerts, w.engine.handle(ev)...)
	}
	// Without new ones, what waits had its try above.
	if len(alerts) > 0 {
		w.queue(ctx, alerts)
	}

	switch {
	case len(warnings) == 0:
		m.At = now
	default:
		// Something was not read: wait for it, but not for ever.
		result.Incomplete = true
		if m.At.IsZero() {
			m.At = since.Add(w.o.Overlap)
		}
		if limit := now.Add(-w.o.MaxHold); m.At.Before(limit) {
			warnings = append(slices.Clone(warnings), fmt.Sprintf(
				"the cursor moved on to %s; what could not be read before then is skipped", limit.Format(time.RFC3339)))
			m.At = limit
		}
	}
	result.Warnings = warnings
	if text := strings.Join(warnings, "\n"); text != w.logged {
		w.logged = text
		for _, warning := range warnings {
			w.log("warning: %s", warning)
		}
	}
	w.logLimited()
	if w.reportLost() {
		result.Incomplete = true
	}

	m.forget(m.At.Add(-w.o.Overlap-clockSkew), w.window)
	if err := w.save(ctx); err != nil {
		return err
	}
	return w.undelivered()
}
