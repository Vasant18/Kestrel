package activity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// feed is a log to read from and a cursor to keep.
type feed struct {
	now      time.Time
	events   []model.ActivityEvent
	warnings []string
	err      error

	asked   []time.Time
	state   string
	loadErr error
	saveErr error

	alerts []model.EnrichedAlert
}

func (f *feed) options() Options {
	return Options{
		Rules: every(), Once: true, Now: func() time.Time { return f.now },
		Read: func(_ context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
			f.asked = append(f.asked, since)
			return f.events, f.warnings, f.err
		},
		Load: func(context.Context) (string, error) { return f.state, f.loadErr },
		Save: func(_ context.Context, s string) error {
			if f.saveErr == nil {
				f.state = s
			}
			return f.saveErr
		},
		Notifiers: []model.Notifier{f},
	}
}

func (f *feed) SendFindings(context.Context, []model.Finding) error { return nil }

func (f *feed) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	f.alerts = append(f.alerts, a)
	return nil
}

func (f *feed) run(t *testing.T) Result {
	t.Helper()
	r, err := Run(context.Background(), f.options())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *feed) cursor(t *testing.T) time.Time {
	t.Helper()
	m, err := readMemory(f.state)
	if err != nil {
		t.Fatal(err)
	}
	return m.At
}

func TestCursorAndOverlap(t *testing.T) {
	f := &feed{now: start, events: []model.ActivityEvent{failed("1", -5)}}
	r := f.run(t)
	if !f.asked[0].Equal(start.Add(-defaultLookback)) || !f.cursor(t).Equal(start) || len(f.alerts) != 1 || r.Alerts != 1 || r.Incomplete {
		t.Errorf("first: since %v, cursor %v, %+v", f.asked[0], f.cursor(t), r)
	}
	// The next run reads the overlap again and does not repeat the alert.
	f.now = start.Add(5 * time.Minute)
	f.events = []model.ActivityEvent{failed("1", -5), failed("2", 1), failed("late", -8)}
	r = f.run(t)
	if !f.asked[1].Equal(start.Add(-DefaultOverlap)) || r.Duplicates != 1 || len(f.alerts) != 3 {
		t.Errorf("second: since %v, %d alerts, %+v", f.asked[1], len(f.alerts), r)
	}
	// Alerts come in the order in which things happened.
	if f.alerts[1].Activity.ID != "late" || f.alerts[2].Activity.ID != "2" {
		t.Errorf("order: %s %s", f.alerts[1].Activity.ID, f.alerts[2].Activity.ID)
	}
}

func TestFailedReadKeepsTheCursor(t *testing.T) {
	f := &feed{now: start}
	f.run(t)
	saved := f.state
	f.now = start.Add(48 * time.Hour)
	f.err, f.events = errors.New("throttled"), []model.ActivityEvent{failed("1", 0)}
	r, err := Run(context.Background(), f.options())
	if err == nil || !r.Incomplete || f.state != saved || len(f.alerts) != 0 {
		t.Errorf("err %v, %+v, state changed %v", err, r, f.state != saved)
	}
	// However long it failed, the next read starts where the last good one
	// ended.
	f.err = nil
	f.run(t)
	if got := f.asked[len(f.asked)-1]; !got.Equal(start.Add(-DefaultOverlap)) {
		t.Errorf("since = %v", got)
	}
}

func TestPartialReadHoldsTheCursorForAWhile(t *testing.T) {
	f := &feed{now: start}
	f.run(t)
	f.warnings = []string{"aws: a region was not read"}
	f.now = start.Add(time.Hour)
	f.events = []model.ActivityEvent{failed("1", 50)}
	r := f.run(t)
	if !r.Incomplete || !f.cursor(t).Equal(start) || len(r.Warnings) != 1 {
		t.Errorf("cursor %v, %+v", f.cursor(t), r)
	}
	// Read again, the same event raises nothing.
	f.now = start.Add(2 * time.Hour)
	if r = f.run(t); r.Duplicates != 1 || len(f.alerts) != 1 {
		t.Errorf("%d alerts, %+v", len(f.alerts), r)
	}
	// But not for ever, and then it says what is skipped.
	f.now = start.Add(20 * time.Hour)
	f.events = nil
	r = f.run(t)
	if !f.cursor(t).Equal(f.now.Add(-defaultMaxHold)) || len(r.Warnings) != 2 || !strings.Contains(r.Warnings[1], "skipped") {
		t.Errorf("cursor %v, %v", f.cursor(t), r.Warnings)
	}
}

func TestPartialFirstReadIsReadAgain(t *testing.T) {
	f := &feed{now: start, warnings: []string{"denied"}}
	f.run(t)
	f.now = start.Add(5 * time.Minute)
	f.run(t)
	if !f.asked[1].Equal(f.asked[0]) {
		t.Errorf("since %v, then %v", f.asked[0], f.asked[1])
	}
}

func TestCountAcrossRuns(t *testing.T) {
	f := &feed{now: start}
	o := func() Options { o := f.options(); o.Rules = counting(); return o }
	for i, events := range [][]model.ActivityEvent{
		{failed("1", -2)},
		{failed("1", -2), failed("2", 4)},
		{failed("2", 4), failed("3", 7)},
		{failed("3", 7), failed("4", 8)},
	} {
		f.now = start.Add(time.Duration(i) * 5 * time.Minute)
		f.events = events
		if _, err := Run(context.Background(), o()); err != nil {
			t.Fatal(err)
		}
		if want := []int{0, 0, 1, 1}[i]; len(f.alerts) != want {
			t.Fatalf("run %d: %d alerts, want %d", i, len(f.alerts), want)
		}
	}
}

func TestOldEventsAreNotRaisedAgain(t *testing.T) {
	// A file that is read from the start gives every event each time, also
	// those that are no longer remembered.
	f := &feed{now: start, events: []model.ActivityEvent{failed("old", -55)}}
	f.run(t)
	for i := 1; i <= 3; i++ {
		f.now = start.Add(time.Duration(i) * 30 * time.Minute)
		f.run(t)
	}
	if len(f.alerts) != 1 {
		t.Errorf("%d alerts", len(f.alerts))
	}
}

func TestClockWentBack(t *testing.T) {
	f := &feed{now: start}
	f.run(t)
	f.now = start.Add(-24 * time.Hour)
	f.run(t)
	if got := f.asked[1]; !got.Equal(f.now.Add(-DefaultOverlap)) {
		t.Errorf("since = %v", got)
	}
}

func TestSavedStateThatCannotBeRead(t *testing.T) {
	for _, state := range []string{"{", `{"v":99}`, strings.Repeat("x", maxState+1)} {
		var log strings.Builder
		f := &feed{now: start, state: state, events: []model.ActivityEvent{failed("1", 0)}}
		o := f.options()
		o.Log = &log
		if _, err := Run(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if len(f.alerts) != 1 || !strings.Contains(log.String(), "starting again") {
			t.Errorf("%.10s: %d alerts, %q", state, len(f.alerts), log.String())
		}
	}
}

func TestFailuresOnceAreReturned(t *testing.T) {
	boom := errors.New("boom")
	f := &feed{now: start, loadErr: boom}
	if _, err := Run(context.Background(), f.options()); !errors.Is(err, boom) || len(f.asked) != 0 {
		t.Errorf("load: %v, read %d times", err, len(f.asked))
	}
	f = &feed{now: start, saveErr: boom}
	if _, err := Run(context.Background(), f.options()); !errors.Is(err, boom) {
		t.Errorf("save: %v", err)
	}
	f = &feed{now: start, events: []model.ActivityEvent{failed("1", 0)}}
	o := f.options()
	o.Store = &fakeStore{err: boom}
	if _, err := Run(context.Background(), o); !errors.Is(err, boom) || len(f.alerts) != 1 {
		t.Errorf("an alert that could not be saved must still be sent: %v, %d", err, len(f.alerts))
	}
	o = f.options()
	f.state = ""
	o.Notifiers = []model.Notifier{failing{boom}, f}
	f.alerts = nil
	if _, err := Run(context.Background(), o); !errors.Is(err, boom) || len(f.alerts) != 1 {
		t.Errorf("notify: %v, %d", err, len(f.alerts))
	}
}

type failing struct{ err error }

func (f failing) SendFindings(context.Context, []model.Finding) error  { return f.err }
func (f failing) SendAlert(context.Context, model.EnrichedAlert) error { return f.err }

func TestCancelledOnceIsNotSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &feed{now: start}
	o := f.options()
	o.Read = func(context.Context, time.Time) ([]model.ActivityEvent, []string, error) {
		cancel()
		return nil, nil, context.Canceled
	}
	if _, err := Run(ctx, o); !errors.Is(err, context.Canceled) {
		t.Errorf("once: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	o.Once = false
	if _, err := Run(ctx, o); err != nil {
		t.Errorf("a watch that is stopped: %v", err)
	}
}

func TestNothingToDoIsRefused(t *testing.T) {
	f := &feed{now: start}
	for name, change := range map[string]func(*Options){
		"no rules":    func(o *Options) { o.Rules = nil },
		"empty rules": func(o *Options) { o.Rules = builtin(t); o.Rules.Activity = nil },
		"no read":     func(o *Options) { o.Read = nil },
	} {
		o := f.options()
		change(&o)
		if _, err := Run(context.Background(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var log strings.Builder
	f := &feed{now: start, events: []model.ActivityEvent{failed("1", 0)}}
	o := f.options()
	o.Once, o.Every, o.Log = false, time.Millisecond, &log
	reads := 0
	var asked []time.Time
	// The clock moves with every look at it, so a cursor that moved would show.
	now := start
	o.Now = func() time.Time { now = now.Add(time.Second); return now }
	o.Read = func(_ context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
		reads++
		asked = append(asked, since)
		switch reads {
		case 2:
			return nil, nil, errors.New("try \x1b[2J again")
		case 4:
			cancel()
		}
		return f.events, nil, nil
	}
	r, err := Run(ctx, o)
	if err != nil || reads != 4 || len(f.alerts) != 1 || !r.Incomplete {
		t.Errorf("%v after %d reads, %d alerts, %+v", err, reads, len(f.alerts), r)
	}
	// The read after the failed one starts where the failed one did.
	if len(asked) == 4 && (!asked[2].Equal(asked[1]) || !asked[3].After(asked[2])) {
		t.Errorf("asked since %v", asked)
	}
	if !strings.Contains(log.String(), "try ?[2J again") {
		t.Errorf("log: %q", log.String())
	}

	// A first read that fails ends the watch.
	o.Read = func(context.Context, time.Time) ([]model.ActivityEvent, []string, error) {
		return nil, nil, errors.New("denied")
	}
	if _, err := Run(context.Background(), o); err == nil {
		t.Error("a watch that can read nothing kept going")
	}
}

type fakeStore struct {
	taken time.Time
	nodes []model.Node
	edges []model.Edge
	saved []model.EnrichedAlert
	err   error
}

func (s *fakeStore) Latest(context.Context) (time.Time, []model.Node, []model.Edge, error) {
	return s.taken, s.nodes, s.edges, nil
}

func (s *fakeStore) SaveAlert(_ context.Context, a model.EnrichedAlert) error {
	s.saved = append(s.saved, a)
	return s.err
}

func node(id string, t model.NodeType, p map[string]any) model.Node {
	return model.Node{ID: id, Type: t, Properties: p}
}

func TestBlastRadius(t *testing.T) {
	const (
		account = "account:aws:111122223333"
		alice   = "identity:aws:arn:aws:iam::111122223333:user/alice"
		role    = "identity:aws:arn:aws:iam::111122223333:role/app"
		owner   = "identity:aws:arn:aws:iam::111122223333:role/owner"
		reader  = "identity:aws:arn:aws:iam::111122223333:role/reader"
		guest   = "identity:aws:arn:aws:iam::444455556666:role/guest"
		bucket  = "bucket:aws:arn:aws:s3:::data"
		plain   = "bucket:aws:arn:aws:s3:::plain"
		group   = "identity:gcp:sa@example.com"
	)
	store := &fakeStore{
		taken: start,
		nodes: []model.Node{
			node(account, model.NodeAccount, map[string]any{model.PropAccount: "111122223333"}),
			node(alice, model.NodeIdentity, map[string]any{model.PropMFA: false, model.PropSignInName: "alice@example.com"}),
			node(role, model.NodeIdentity, nil),
			node(owner, model.NodeIdentity, map[string]any{model.PropAdmin: true}),
			node(reader, model.NodeIdentity, nil),
			node(guest, model.NodeIdentity, map[string]any{model.PropExternal: true, model.PropMFA: true}),
			node(group, model.NodeIdentity, map[string]any{model.PropSignInName: "sa@example.com"}),
			node(bucket, model.NodeBucket, map[string]any{model.PropAccount: "111122223333"}),
			node(plain, model.NodeBucket, map[string]any{model.PropAccount: "111122223333"}),
		},
		edges: []model.Edge{
			{From: alice, To: role, Type: model.EdgeCanAssume},
			{From: role, To: owner, Type: model.EdgeCanAssume},
			{From: owner, To: alice, Type: model.EdgeCanAssume}, // a loop
			{From: role, To: bucket, Type: model.EdgeCanRead},
			{From: bucket, To: "data:pii", Type: model.EdgeHoldsData},
			{From: reader, To: account, Type: model.EdgeCanRead, Properties: map[string]any{model.PropAllOf: "BUCKET"}},
			{From: guest, To: plain, Type: model.EdgeCanRead},
		},
	}
	tests := []struct {
		name  string
		event model.ActivityEvent
		want  []string
	}{
		{"through two roles", model.ActivityEvent{Actor: alice}, []string{TagCanAdminAccount, TagCanReachData, TagNoMFA}},
		{"by sign-in name", model.ActivityEvent{Actor: "alice@example.com"}, []string{TagCanAdminAccount, TagCanReachData, TagNoMFA}},
		{"an admin", model.ActivityEvent{Actor: owner}, []string{TagAdmin, TagCanAdminAccount, TagCanReachData}},
		{"all stores of an account", model.ActivityEvent{Actor: reader}, []string{TagCanReachData}},
		{"a store without sensitive data", model.ActivityEvent{Actor: guest}, []string{TagExternal}},
		{"what the event says", model.ActivityEvent{Actor: guest, Root: yes(), MFA: no()}, []string{TagExternal, TagRoot, TagNoMFA}},
		{"not known", model.ActivityEvent{Actor: "mallory", Root: yes()}, []string{TagRoot, TagNotScanned}},
		{"anonymous", model.ActivityEvent{Actor: "system:anonymous", Anonymous: yes()}, []string{}},
		{"an identity of another cloud", model.ActivityEvent{Actor: group}, []string{TagNotScanned}},
		{"not an identity", model.ActivityEvent{Actor: bucket}, []string{TagNotScanned}},
	}
	f := &feed{now: start}
	for i, tt := range tests {
		ev := tt.event
		ev.ID, ev.Provider, ev.Action, ev.Time = tt.name, "aws", "x:y", start.Add(time.Duration(i)*time.Second)
		f.events = append(f.events, ev)
	}
	o := f.options()
	o.Store = store
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(f.alerts) != len(tests) || len(store.saved) != len(tests) {
		t.Fatalf("%d sent, %d saved", len(f.alerts), len(store.saved))
	}
	for i, tt := range tests {
		if got := f.alerts[i].BlastRadius; !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}

	// Without a scan nothing is known about anyone.
	f = &feed{now: start, events: []model.ActivityEvent{failed("1", 0)}}
	o = f.options()
	o.Store = &fakeStore{}
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := f.alerts[0].BlastRadius; !slices.Equal(got, []string{TagNotScanned}) {
		t.Errorf("no scan: %v", got)
	}
}
