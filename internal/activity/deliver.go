package activity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	// maxPending is how many alerts wait for a destination. Past it the oldest
	// are dropped, and that is said.
	maxPending = 500
	// After this many failures in a row a destination is left alone for a
	// while, so that one that is down does not hold up the reading of the log.
	maxFailures = 3
)

// ErrUndelivered is in the error of a run that leaves alerts waiting.
var ErrUndelivered = errors.New("activity: alerts wait to be delivered")

// destination is where alerts go. Its name is how the saved state says that it
// took an alert.
type destination struct {
	name string
	send func(context.Context, model.EnrichedAlert) error

	failures int // in a row
	restTill time.Time
	err      error // of the last try
}

// destinations names the store and the notifiers by what they are, so that the
// same ones are recognised in a later run.
func destinations(o *Options) []*destination {
	var out []*destination
	if o.Store != nil {
		out = append(out, &destination{name: "store", send: func(ctx context.Context, a model.EnrichedAlert) error {
			// Saved even while shutting down.
			return o.Store.SaveAlert(context.WithoutCancel(ctx), a)
		}})
	}
	of := map[string]int{}
	for _, n := range o.Notifiers {
		name := fmt.Sprintf("%T", n)
		if of[name]++; of[name] > 1 {
			name = fmt.Sprintf("%s#%d", name, of[name])
		}
		out = append(out, &destination{name: name, send: func(ctx context.Context, a model.EnrichedAlert) error {
			send, stop := context.WithTimeout(ctx, sendTimeout)
			defer stop()
			return n.SendAlert(send, a)
		}})
	}
	return out
}

// queue adds new alerts and delivers what can be delivered.
func (w *watcher) queue(ctx context.Context, alerts []model.EnrichedAlert) {
	if len(w.destinations) == 0 {
		return
	}
	for _, a := range alerts {
		w.engine.memory.Pending = append(w.engine.memory.Pending, pending{Alert: a})
	}
	w.flush(ctx)
	m := &w.engine.memory
	if over := len(m.Pending) - maxPending; over > 0 {
		m.Pending = slices.Delete(m.Pending, 0, over)
		w.engine.stats.Dropped += over
		w.changed = true
		w.log("%d alerts could not be delivered and were dropped, the oldest of those waiting", over)
	}
}

// flush sends each waiting alert to the destinations that have not taken it.
// What has failed least often goes first, so that one alert that a destination
// refuses does not stand in the way of the others.
func (w *watcher) flush(ctx context.Context) {
	m := &w.engine.memory
	order := make([]int, len(m.Pending))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(m.Pending[a].Tries, m.Pending[b].Tries) })

	delivered := make([]bool, len(m.Pending))
	for _, i := range order {
		p := &m.Pending[i]
		owed := false
		for _, d := range w.destinations {
			if slices.Contains(p.Done, d.name) {
				continue
			}
			if w.o.Now().Before(d.restTill) {
				owed = true
				continue
			}
			err := d.send(ctx, p.Alert)
			if err == nil {
				p.Done = append(p.Done, d.name)
				d.failures, d.err, w.changed = 0, nil, true
				continue
			}
			owed = true
			d.err = err
			// A send cut short by shutting down says nothing about the
			// destination.
			if ctx.Err() == nil {
				p.Tries++
				w.changed = true
				if d.failures++; d.failures >= maxFailures {
					d.restTill = w.o.Now().Add(w.o.Every)
				}
			}
		}
		delivered[i] = !owed
	}
	kept := m.Pending[:0]
	for i, p := range m.Pending {
		if !delivered[i] {
			kept = append(kept, p)
		}
	}
	clear(m.Pending[len(kept):])
	m.Pending = kept
}

// undelivered is the error of a run that leaves alerts behind.
func (w *watcher) undelivered() error {
	waiting := len(w.engine.memory.Pending)
	if waiting == 0 {
		return nil
	}
	for _, d := range w.destinations {
		if d.err != nil {
			return fmt.Errorf("%w: %d will be tried again: %w", ErrUndelivered, waiting, d.err)
		}
	}
	return fmt.Errorf("%w: %d will be tried again", ErrUndelivered, waiting)
}
