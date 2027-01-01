package activity

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// saveEvery is how often the state of a followed log is saved while alerts come.
// The state can be some megabytes.
const saveEvery = 10 * time.Second

// Follow raises alerts for events as a source gives them, such as the lines of
// an audit file, and returns when the source does. The source must stop when the
// error of emit is not nil.
//
// Events are told apart by their id alone, not by their time, so that a second
// file or a rotated one is judged whatever time it covers, and a file that is
// read again raises nothing twice. Options.Read, Lookback, MaxHold, Overlap and
// Once are not used.
func Follow(ctx context.Context, o Options, source func(ctx context.Context, emit func(model.ActivityEvent) error) error) (Result, error) {
	var result Result
	if source == nil {
		return result, errors.New("activity: there is nothing to read from")
	}
	w, err := newWatcher(ctx, &o)
	if err != nil {
		return result, err
	}

	var (
		mu        sync.Mutex // the engine is used by emit and by the retries
		saveErr   error
		refreshed time.Time
		saved     = o.Now()
	)
	save := func() {
		w.changed, saved = false, o.Now()
		if err := w.save(ctx); err != nil {
			saveErr = err
			w.log("%v", err)
		}
	}
	// What waits is sent at the start, and again while the log is quiet.
	w.queue(ctx, nil)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(o.Every)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				mu.Lock()
				if len(w.engine.memory.Pending) > 0 {
					w.queue(ctx, nil)
				}
				if w.changed {
					save()
				}
				mu.Unlock()
			}
		}
	}()

	err = source(ctx, func(ev model.ActivityEvent) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		mu.Lock()
		defer mu.Unlock()
		now := o.Now()
		if now.Sub(refreshed) >= o.Every {
			w.refresh(ctx)
			refreshed = now
		}
		seen := len(w.engine.memory.Seen)
		alerts := w.engine.handle(ev)
		w.changed = w.changed || len(w.engine.memory.Seen) != seen
		if len(alerts) > 0 {
			w.queue(ctx, alerts)
			w.logLimited()
			if now.Sub(saved) >= saveEvery {
				save()
			}
		}
		return nil
	})
	close(stop)
	<-stopped

	w.logLimited()
	lost := w.reportLost()
	result.Stats, result.Reads, result.Incomplete = w.engine.stats, 1, lost
	if w.changed {
		save()
	}
	switch {
	case ctx.Err() != nil:
		return result, nil // stopping is the normal end
	case err != nil:
		result.Incomplete = true
		return result, errors.Join(fmt.Errorf("activity: reading the audit log: %w", err), saveErr, w.undelivered())
	}
	return result, errors.Join(saveErr, w.undelivered())
}
