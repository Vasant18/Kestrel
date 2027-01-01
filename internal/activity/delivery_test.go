package activity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Audit logs make an event readable well after its time: Azure says 3 to 20
// minutes, CloudTrail about 5 and at times more.
func TestLateEventsAreMet(t *testing.T) {
	for _, delay := range []time.Duration{1, 9, 12, 18, 29} {
		delay *= time.Minute
		ev := failed("1", 0)
		f := &feed{}
		for f.now = start.Add(-4 * time.Minute); f.now.Before(start.Add(time.Hour)); f.now = f.now.Add(5 * time.Minute) {
			o := f.options()
			o.Read = func(_ context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
				if f.now.Before(ev.Time.Add(delay)) || ev.Time.Before(since) {
					return nil, nil, nil
				}
				return []model.ActivityEvent{ev}, nil, nil
			}
			if _, err := Run(context.Background(), o); err != nil {
				t.Fatal(err)
			}
		}
		if len(f.alerts) != 1 {
			t.Errorf("readable after %v: %d alerts", delay, len(f.alerts))
		}
	}
}

// flood gives n events that each raise an alert unless they were seen.
func flood(e *engine, n int) (alerts int) {
	for i := range n {
		ev := failed(strconv.Itoa(i), 0)
		ev.Time = start.Add(time.Duration(i) * time.Millisecond)
		// Own actors, so that the limit of alerts a minute hides nothing.
		ev.Actor = strconv.Itoa(i)
		alerts += len(e.handle(ev))
	}
	return alerts
}

func TestABusyOverlapIsRemembered(t *testing.T) {
	e := newEngine(every(), "", clock(start.Add(time.Hour)))
	if n := flood(e, 90_000); n != 90_000 {
		t.Fatalf("%d alerts", n)
	}
	if n := flood(e, 90_000); n != 0 {
		t.Errorf("read again, %d alerts were repeated", n)
	}
	if e.stats.Duplicates != 90_000 || e.stats.Forgotten != 0 {
		t.Errorf("not all were remembered: %+v", e.stats)
	}
}

// Past what can be remembered, what was forgotten is left out and not raised
// again.
func TestAFullMemoryDoesNotRepeatAlerts(t *testing.T) {
	e := newEngine(every(), "", clock(start.Add(time.Hour)))
	const many = 120_000
	if n := flood(e, many); n != many {
		t.Fatalf("%d alerts", n)
	}
	if n := flood(e, many); n != 0 {
		t.Errorf("read again, %d alerts were repeated", n)
	}
}

func TestAFullMemoryIsSaid(t *testing.T) {
	var events []model.ActivityEvent
	for i := range 120_000 {
		ev := failed(strconv.Itoa(i), 0)
		ev.Time = start.Add(time.Duration(i-130_000) * time.Millisecond)
		events = append(events, ev)
	}
	f := &feed{now: start, events: events}
	var log strings.Builder
	o := f.options()
	o.Log = &log
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	// Everything was judged, and the log says that not all of it is remembered.
	if r.Incomplete || !strings.Contains(log.String(), "remember") {
		t.Errorf("first: incomplete %v, log %q", r.Incomplete, log.String())
	}
	// Read again, the forgotten ones can not be told from late ones.
	log.Reset()
	f.now = start.Add(time.Minute)
	if r, err = Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !r.Incomplete || r.Forgotten == 0 || r.Alerts != 0 || !strings.Contains(log.String(), "not judged") {
		t.Errorf("second: %+v, log %q", r, log.String())
	}
}

// follow runs one audit file through the rules, keeping the state in f.
func (f *feed) follow(t *testing.T, set *rules.Set, events ...model.ActivityEvent) (Result, string) {
	t.Helper()
	var log strings.Builder
	o := f.options()
	o.Rules, o.Log = set, &log
	r, err := Follow(context.Background(), o, func(_ context.Context, emit func(model.ActivityEvent) error) error {
		for _, ev := range events {
			if err := emit(ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, log.String()
}

// A cluster has one cursor, and may have a file for each API server, or a file
// that was rotated away.
func TestAnotherAuditFileIsJudged(t *testing.T) {
	f := &feed{now: start.Add(48 * time.Hour)}
	first := []model.ActivityEvent{failed("a1", 60), failed("a2", 24*60)}
	second := []model.ActivityEvent{failed("b1", 30), failed("b2", 90)}
	f.follow(t, every(), first...)
	f.follow(t, every(), second...)
	if len(f.alerts) != 4 {
		t.Fatalf("%d alerts for two files of two events", len(f.alerts))
	}
	// Both again, and nothing is raised twice.
	for _, file := range [][]model.ActivityEvent{first, second, first} {
		if r, log := f.follow(t, every(), file...); r.Alerts != 0 || r.Incomplete {
			t.Errorf("replay: %+v %q", r, log)
		}
	}
}

// An earlier burst is counted even when a later one of the same actor was seen
// first.
func TestOlderBurstsAreCounted(t *testing.T) {
	for name, tt := range map[string]struct {
		minutes []int
		alerts  int
	}{
		"after a later alert":                              {[]int{60, 61, 62, 10, 11, 12}, 2},
		"after a later half":                               {[]int{60, 61, 10, 11, 12}, 1},
		"a later one between":                              {[]int{10, 11, 60, 12}, 1},
		"late ones of one burst":                           {[]int{1, 2, 3, 0, 0, 0}, 1},
		"two files taking turns":                           {[]int{10, 60, 11, 61, 12, 62}, 2},
		"a burst before a list of later ones that is full": {[]int{100, 200, 300, 400, 500, 600, 10, 11, 12}, 1},
	} {
		e := newEngine(counting(), "", clock(start.Add(24*time.Hour)))
		n := 0
		for i, minute := range tt.minutes {
			n += len(e.handle(failed(fmt.Sprint("e", i), minute)))
		}
		if n != tt.alerts {
			t.Errorf("%s: %d alerts, want %d", name, n, tt.alerts)
		}
	}
}

// inbox is a destination that can be down.
type inbox struct {
	down  bool
	tries int
	got   []model.EnrichedAlert
}

var errDown = errors.New("webhook down")

func (i *inbox) SendFindings(context.Context, []model.Finding) error { return nil }

func (i *inbox) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	i.tries++
	if i.down {
		return errDown
	}
	i.got = append(i.got, a)
	return nil
}

func ids(alerts []model.EnrichedAlert) []string {
	var out []string
	for _, a := range alerts {
		out = append(out, a.Activity.ID)
	}
	return out
}

func TestAnAlertThatWasNotSentIsSentLater(t *testing.T) {
	f := &feed{now: start, events: []model.ActivityEvent{failed("1", -1)}}
	hook := &inbox{down: true}
	run := func() error {
		o := f.options()
		o.Notifiers = []model.Notifier{f, hook}
		_, err := Run(context.Background(), o)
		return err
	}
	if err := run(); !errors.Is(err, errDown) || !errors.Is(err, ErrUndelivered) {
		t.Fatalf("first: %v", err)
	}
	if hook.tries != 1 {
		t.Errorf("%d tries for one alert in one run", hook.tries)
	}
	// Long after the event left the overlap.
	f.now, f.events = start.Add(3*time.Hour), nil
	if err := run(); !errors.Is(err, errDown) {
		t.Errorf("still down: %v", err)
	}
	hook.down = false
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(hook.got), []string{"1"}) || !slices.Equal(ids(f.alerts), []string{"1"}) {
		t.Errorf("the webhook got %v, the destination that accepted it %v", ids(hook.got), ids(f.alerts))
	}
}

func TestAnAlertThatWasNotSavedIsSavedLater(t *testing.T) {
	f := &feed{now: start, events: []model.ActivityEvent{failed("1", -1)}}
	store := &fakeStore{err: errDown}
	run := func() error {
		o := f.options()
		o.Store = store
		_, err := Run(context.Background(), o)
		return err
	}
	if err := run(); !errors.Is(err, errDown) {
		t.Fatalf("first: %v", err)
	}
	store.err, store.saved, f.events = nil, nil, nil
	for range 2 {
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(ids(store.saved), []string{"1"}) || len(f.alerts) != 1 {
		t.Errorf("saved %v, sent %d times", ids(store.saved), len(f.alerts))
	}
}

func TestUndeliveredAlertsAreBounded(t *testing.T) {
	var events []model.ActivityEvent
	for i := range 3_000 {
		ev := failed(strconv.Itoa(i), -1)
		ev.Actor = strconv.Itoa(i)
		events = append(events, ev)
	}
	f := &feed{now: start, events: events}
	hook := &inbox{down: true}
	var log strings.Builder
	o := f.options()
	o.Notifiers, o.Log = []model.Notifier{hook}, &log
	if _, err := Run(context.Background(), o); err == nil {
		t.Fatal("no error")
	}
	// A destination that is down is not tried for every alert.
	if hook.tries > 5 {
		t.Errorf("%d tries at a destination that is down", hook.tries)
	}
	if !strings.Contains(log.String(), "dropped") {
		t.Errorf("what is dropped is not reported: %q", log.String())
	}
	if len(f.state) > maxState/2 {
		t.Errorf("the state is %d bytes", len(f.state))
	}
	hook.down, hook.tries, f.events = false, 0, nil
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	// The newest are the ones kept.
	if n := len(hook.got); n == 0 || n >= len(events) || hook.got[n-1].Activity.ID != events[len(events)-1].ID {
		t.Errorf("%d delivered", n)
	}
}

// picky refuses some alerts every time.
type picky struct {
	refuses []string
	got     []string
}

func (p *picky) SendFindings(context.Context, []model.Finding) error { return nil }

func (p *picky) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	if slices.Contains(p.refuses, a.Activity.ID) {
		return errDown
	}
	p.got = append(p.got, a.Activity.ID)
	return nil
}

func TestRefusedAlertsDoNotStandInTheWay(t *testing.T) {
	f := &feed{now: start}
	for i, id := range []string{"no1", "no2", "no3", "yes1", "yes2"} {
		f.events = append(f.events, failed(id, i-10))
	}
	hook := &picky{refuses: []string{"no1", "no2", "no3"}}
	o := f.options()
	o.Notifiers = []model.Notifier{hook}
	for range 2 {
		if _, err := Run(context.Background(), o); !errors.Is(err, ErrUndelivered) {
			t.Fatal(err)
		}
		f.now, f.events = f.now.Add(time.Hour), nil
	}
	if !slices.Equal(hook.got, []string{"yes1", "yes2"}) {
		t.Errorf("got %v", hook.got)
	}
}

func TestFollowThatLeavesAlertsWaitingFails(t *testing.T) {
	f := &feed{now: start}
	o := f.options()
	o.Notifiers = []model.Notifier{&inbox{down: true}}
	_, err := Follow(context.Background(), o, func(_ context.Context, emit func(model.ActivityEvent) error) error {
		return emit(failed("1", 0))
	})
	if !errors.Is(err, ErrUndelivered) {
		t.Errorf("%v", err)
	}
}

func TestFollowSaysBothThatItCouldNotReadAndNotDeliver(t *testing.T) {
	f := &feed{now: start}
	o := f.options()
	o.Notifiers = []model.Notifier{&inbox{down: true}}
	broken := errors.New("lines could not be read")
	_, err := Follow(context.Background(), o, func(_ context.Context, emit func(model.ActivityEvent) error) error {
		if err := emit(failed("1", 0)); err != nil {
			return err
		}
		return broken
	})
	if !errors.Is(err, broken) || !errors.Is(err, ErrUndelivered) || !errors.Is(err, errDown) {
		t.Errorf("%v", err)
	}
}

// A followed log may say nothing new for a long time.
func TestFollowSendsAgainByItself(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f := &feed{now: start}
	hook := &flaky{failures: 3, sent: make(chan struct{})}
	o := f.options()
	o.Notifiers, o.Every, o.Now = []model.Notifier{hook}, 5*time.Millisecond, time.Now
	_, err := Follow(ctx, o, func(ctx context.Context, emit func(model.ActivityEvent) error) error {
		ev := failed("1", 0)
		ev.Time = time.Now()
		if err := emit(ev); err != nil {
			return err
		}
		select {
		case <-hook.sent:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil || ctx.Err() != nil {
		t.Errorf("not sent again: %v %v", err, ctx.Err())
	}
}

// flaky fails a number of times and then accepts.
type flaky struct {
	failures int
	sent     chan struct{}
}

func (f *flaky) SendFindings(context.Context, []model.Finding) error { return nil }

func (f *flaky) SendAlert(context.Context, model.EnrichedAlert) error {
	if f.failures > 0 {
		f.failures--
		return errDown
	}
	close(f.sent)
	return nil
}
