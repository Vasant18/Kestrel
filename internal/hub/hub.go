// Package hub holds what turns one Kestrel into the place others report to: the
// accounts and tokens, the checks on everything that is pushed, the queue that
// evaluates a workspace after a push, and the client that does the pushing.
package hub

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

// Judge applies the rules to the newest scans of a workspace. The caller of New
// passes it in, so that the hub does not choose the rules.
type Judge func(scans []model.Scan, at time.Time) *graph.Evaluation

// Options make a Hub.
type Options struct {
	Store *graph.Store
	// Judge evaluates. Without it the hub only manages users and tokens, and
	// takes no pushes.
	Judge Judge
	// Limits lowers what one push may hold; a field left at 0 keeps the default,
	// and none can be raised.
	Limits Limits
	Now    func() time.Time // nil: time.Now
	Log    func(format string, args ...any)
}

// Hub is safe for concurrent use.
type Hub struct {
	store  *graph.Store
	judge  Judge
	limits Limits
	now    func() time.Time
	logf   func(format string, args ...any)

	hashing chan struct{} // passwords being hashed
	reading chan struct{} // pushes being taken apart
	alerts  *meter        // how many, by token
	volume  *meter        // and how many bytes

	arriving chan struct{} // pushes on their way in
	spool    string        // where they wait
	retry    []time.Duration
	quit     chan struct{} // closed by Close

	flights map[string]bool // token and kind of a push under way, under mu

	mu      sync.Mutex
	idle    *sync.Cond
	running map[string]bool // workspaces that are being evaluated
	again   map[string]bool // and have to be once more
	failed  map[string]bool // whose last evaluation did not finish
	left    map[string]bool // whose judging never ended, in a hub that stopped
	closed  bool
	slots   chan struct{} // evaluations at once, over all workspaces
}

const (
	hashesAtOnce      = 4
	pushesAtOnce      = 2  // each may hold hundreds of megabytes
	uploadsAtOnce     = 32 // each waits in a file
	evaluationsAtOnce = 2
)

// An evaluation that failed, because the database was busy or full, is tried
// again after these waits.
var retries = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute, 5 * time.Minute}

// New returns a hub. With a Judge it also evaluates, in the background, every
// workspace whose newest scans are not in its newest evaluation, so that a hub
// that stopped between a push and its evaluation catches up. A workspace that
// was being judged when a hub stopped is left alone: judging it may be what
// stopped it.
func New(o Options) (*Hub, error) {
	if o.Store == nil {
		return nil, errors.New("hub: no store")
	}
	h := &Hub{
		store: o.Store, judge: o.Judge, limits: o.Limits.bounded(), now: o.Now, logf: o.Log,
		hashing: make(chan struct{}, hashesAtOnce),
		reading: make(chan struct{}, pushesAtOnce),
		slots:   make(chan struct{}, evaluationsAtOnce),
		running: map[string]bool{},
		again:   map[string]bool{},
		failed:  map[string]bool{},
		left:    map[string]bool{},

		arriving: make(chan struct{}, uploadsAtOnce),
		spool:    o.Store.Dir(),
		retry:    retries,
		quit:     make(chan struct{}),
		flights:  map[string]bool{},
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.logf == nil {
		h.logf = log.Printf
	}
	h.idle = sync.NewCond(&h.mu)
	h.alerts = newMeter(h.limits.AlertsPerMinute, time.Minute)
	h.volume = newMeter(int(h.limits.AlertBytesPerMinute), time.Minute)
	if h.judge != nil {
		if err := h.resume(context.Background()); err != nil {
			return nil, fmt.Errorf("hub: %w", err)
		}
	}
	return h, nil
}

func (h *Hub) resume(ctx context.Context) error {
	workspaces, err := h.store.Workspaces(ctx)
	if err != nil {
		return err
	}
	judging, err := h.store.Judging(ctx)
	if err != nil {
		return err
	}
	for _, w := range judging {
		h.mu.Lock()
		h.left[w] = true
		h.mu.Unlock()
		h.logf("hub: judging the workspace %s did not finish the last time, so it is not started again by itself; "+
			"the next push tries again, as does a restart after kestrel forget", sanitize.Text(w, 64))
	}
	for _, w := range workspaces {
		if h.Unfinished(w) {
			continue
		}
		scans, err := h.store.LatestScans(ctx, w)
		if err != nil {
			return err
		}
		e, err := h.store.LatestEvaluation(ctx, w)
		if err != nil {
			return err
		}
		if Pending(scans, e) {
			h.Evaluate(w)
		}
	}
	return nil
}

// Pending reports whether there is a scan that the evaluation did not use.
func Pending(scans []model.Scan, e *graph.Evaluation) bool {
	used := map[string]time.Time{}
	if e != nil {
		for _, s := range e.Sources {
			used[s.Key()] = s.TakenAt
		}
	}
	for _, s := range scans {
		if at, ok := used[s.Source.Key()]; !ok || !at.Equal(s.TakenAt) {
			return true
		}
	}
	return false
}

// Evaluate asks for a workspace to be judged again. It returns at once. A
// workspace is never evaluated twice at the same time: requests that arrive while
// it runs become one more run after it.
func (h *Hub) Evaluate(workspace string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.judge == nil || h.closed {
		return
	}
	delete(h.left, workspace)
	if h.running[workspace] {
		h.again[workspace] = true
		return
	}
	h.running[workspace] = true
	go h.work(workspace)
}

func (h *Hub) work(workspace string) {
	attempt := 0
	for {
		h.mu.Lock()
		delete(h.again, workspace) // this run sees what was asked for so far
		h.mu.Unlock()
		h.slots <- struct{}{}
		err := h.evaluate(context.Background(), workspace)
		<-h.slots
		if err != nil {
			h.logf("hub: evaluating the workspace %s: %s", sanitize.Text(workspace, 64), sanitize.Text(err.Error(), 500))
		}
		h.mu.Lock()
		h.failed[workspace] = err != nil
		closed := h.closed
		h.mu.Unlock()
		// A fault in the rules or the data comes back however often it is tried.
		var fault *fault
		if err != nil && !errors.As(err, &fault) && !closed && attempt < len(h.retry) {
			select {
			case <-time.After(h.retry[attempt]):
				attempt++
				continue
			case <-h.quit:
			}
		}
		h.mu.Lock()
		if h.again[workspace] {
			attempt = 0
			h.mu.Unlock()
			continue
		}
		delete(h.running, workspace)
		h.idle.Broadcast()
		h.mu.Unlock()
		return
	}
}

// fault is an evaluation that broke off.
type fault struct{ cause any }

func (f *fault) Error() string { return fmt.Sprintf("the evaluation failed: %v", f.cause) }

func (h *Hub) evaluate(ctx context.Context, workspace string) (err error) {
	// Noted before anything large is read, and taken back however this ends. A
	// note that is still there at the next start means that the process died.
	if err := h.store.SetJudging(ctx, workspace, true); err != nil {
		return err
	}
	defer func() {
		// What is evaluated came from outside: a fault in judging it must not
		// end the hub.
		if r := recover(); r != nil {
			err = &fault{r}
		}
		if done := h.store.SetJudging(ctx, workspace, false); done != nil && err == nil {
			err = done
		}
	}()
	scans, err := h.store.LatestScans(ctx, workspace)
	if err != nil || len(scans) == 0 {
		return err
	}
	return h.store.SaveEvaluation(ctx, workspace, h.judge(scans, h.now().UTC()))
}

// Unfinished reports whether judging a workspace never ended in a hub that
// stopped, and it has not been tried since.
func (h *Hub) Unfinished(workspace string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.left[workspace]
}

// Status reports whether a workspace waits for an evaluation, and whether the
// last one failed, in which case what was pushed since is not in the findings.
func (h *Hub) Status(workspace string) (evaluating, failed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.running[workspace], h.failed[workspace]
}

// Wait returns when no evaluation is running or waiting.
func (h *Hub) Wait() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.running) > 0 {
		h.idle.Wait()
	}
}

// Close stops taking new evaluations and waits for those under way. It does not
// close the store.
func (h *Hub) Close() {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.quit)
	}
	h.mu.Unlock()
	h.Wait()
}
