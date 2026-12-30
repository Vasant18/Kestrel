package sensor

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	repeatWindow = 10 * time.Second
	// A container can give every program it starts a new name, so repeats are
	// not all that has to be limited.
	rateWindow   = time.Minute
	maxPerWindow = 20 // alerts of one rule from one container
	maxRecent    = 10_000
	maxNames     = 10_000
	queueLength  = 100
	sendTimeout  = 15 * time.Second
	drainTimeout = 5 * time.Second
	nameTimeout  = 2 * time.Second
)

type logger struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *logger) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "kestrel: "+format+"\n", args...)
}

func clean(err error) string { return sanitize.Text(err.Error(), 300) }

type counters struct {
	suppressed   atomic.Uint64
	healthchecks atomic.Uint64
	limited      atomic.Uint64
	unidentified atomic.Uint64
	queueDropped atomic.Uint64
	sendFailed   atomic.Uint64
	saveFailed   atomic.Uint64
}

// summary describes what was not delivered, "" when nothing was lost.
func (c *counters) summary(lost uint64) string {
	var parts []string
	add := func(n uint64, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(lost, "kernel events lost")
	add(c.suppressed.Load(), "repeat alerts suppressed")
	add(c.healthchecks.Load(), "healthcheck starts not reported")
	add(c.limited.Load(), "alerts over the rate limit not reported")
	add(c.unidentified.Load(), "rule matches in cgroups that could not be identified")
	add(c.queueDropped.Load(), "notifications dropped because a queue was full")
	add(c.sendFailed.Load(), "notifications failed")
	add(c.saveFailed.Load(), "alerts not saved")
	return strings.Join(parts, ", ")
}

// sender delivers to one notifier without holding up event reading.
type sender struct {
	queue  chan model.EnrichedAlert
	done   chan struct{}
	cancel context.CancelFunc
	drain  time.Duration
}

func startSender(n model.Notifier, c *counters, log *logger) *sender {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sender{
		queue:  make(chan model.EnrichedAlert, queueLength),
		done:   make(chan struct{}),
		cancel: cancel,
		drain:  drainTimeout,
	}
	go func() {
		defer close(s.done)
		for alert := range s.queue {
			sendCtx, stop := context.WithTimeout(ctx, sendTimeout)
			if err := n.SendAlert(sendCtx, alert); err != nil {
				c.sendFailed.Add(1)
				log.printf("could not send an alert: %s", clean(err))
			}
			stop()
		}
	}()
	return s
}

func (s *sender) close() {
	close(s.queue)
	select {
	case <-s.done:
	case <-time.After(s.drain):
		s.cancel()
		// A write to a full pipe cannot be cancelled; leave it behind.
		select {
		case <-s.done:
		case <-time.After(s.drain):
		}
	}
	s.cancel()
}

type containerInfo struct {
	name   string
	health healthcheck
}

// names caches what Docker says about containers.
type names struct {
	lookup func(ctx context.Context, id string) (containerInfo, error) // nil without Docker

	mu sync.Mutex
	m  map[string]containerInfo
}

func (n *names) get(ctx context.Context, id string) containerInfo {
	n.mu.Lock()
	info, ok := n.m[id]
	n.mu.Unlock()
	if ok || n.lookup == nil {
		return info
	}
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	info, err := n.lookup(ctx, id)
	if err != nil {
		return containerInfo{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil || len(n.m) >= maxNames {
		n.m = map[string]containerInfo{}
	}
	n.m[id] = info
	return info
}

type repeatKey struct{ rule, container, filename string }

type startKey struct{ container, filename string }

type rateKey struct{ rule, container string }

type rate struct {
	since time.Time
	n     int
}

// pipeline turns events into alerts. handle is called from one goroutine.
type pipeline struct {
	rules          *rules.Set
	containersOnly bool
	resolve        func(cgroupID uint64, pid uint32) (string, bool)
	names          *names
	enricher       *enricher
	senders        []*sender
	counters       *counters
	log            *logger
	now            func() time.Time
	recent         map[repeatKey]time.Time // when an alert was raised
	started        map[startKey]time.Time  // when a matching program last started
	rates          map[rateKey]rate        // alerts raised in the current window
}

func (p *pipeline) handle(ctx context.Context, ev model.RuntimeEvent) {
	// Rules first: most program starts match none and need no lookup.
	matched := p.rules.Match(ev.Filename, ev.Comm)
	if len(matched) == 0 {
		return
	}
	id, ok := p.resolve(ev.CgroupID, ev.PID)
	if !ok {
		p.counters.unidentified.Add(1)
	}
	if id == "" && p.containersOnly {
		return
	}
	gap, seenBefore := p.since(startKey{id, ev.Filename})
	var fresh []rules.RuntimeRule
	for _, r := range matched {
		if p.repeated(repeatKey{r.ID, id, ev.Filename}) {
			p.counters.suppressed.Add(1)
			continue
		}
		fresh = append(fresh, r)
	}
	if len(fresh) == 0 {
		return
	}

	where := "a process outside any identified container"
	radius := []string{}
	note := ""
	if id != "" {
		info := p.names.get(ctx, id)
		if info.health.runs(ev.Filename) {
			if seenBefore && info.health.onSchedule(gap) {
				p.counters.healthchecks.Add(1)
				return
			}
			note = " (its healthcheck runs this too; starts on the healthcheck's schedule are counted, not reported)"
		}
		ev.ContainerID = id
		ev.ContainerName = info.name
		where = ev.ContainerName
		if where == "" {
			where = model.ShortID(id)
		}
		radius = p.enricher.radius(id)
	}
	for _, r := range fresh {
		p.remember(repeatKey{r.ID, id, ev.Filename})
		if ok, first := p.allow(rateKey{r.ID, id}); !ok {
			p.counters.limited.Add(1)
			if first {
				p.log.printf("more than %d %s alerts in %s from %s; the rest of them are counted, not reported",
					maxPerWindow, sanitize.Text(r.ID, 32), rateWindow, sanitize.Text(where, 128))
			}
			continue
		}
		alert := model.EnrichedAlert{
			RuleID:   r.ID,
			Severity: r.Severity,
			Message: fmt.Sprintf("%s: %s in %s%s", r.Title,
				sanitize.Text(ev.Filename, 256), sanitize.Text(where, 128), note),
			Event:       ev,
			BlastRadius: radius,
		}
		// Saved even while shutting down.
		if err := p.enricher.store.SaveAlert(context.WithoutCancel(ctx), alert); err != nil {
			p.counters.saveFailed.Add(1)
			p.log.printf("could not save an alert: %s", clean(err))
		}
		for _, s := range p.senders {
			select {
			case s.queue <- alert:
			default:
				p.counters.queueDropped.Add(1)
			}
		}
	}
}

// repeated reports whether the same alert was raised within the window, which
// is counted from the alert that was raised, not from the last repeat.
func (p *pipeline) repeated(k repeatKey) bool {
	at, ok := p.recent[k]
	return ok && p.now().Sub(at) < repeatWindow
}

func (p *pipeline) remember(k repeatKey) {
	now := p.now()
	if p.recent == nil {
		p.recent = map[repeatKey]time.Time{}
	}
	if len(p.recent) >= maxRecent {
		for old, at := range p.recent {
			if now.Sub(at) >= repeatWindow {
				delete(p.recent, old)
			}
		}
		if len(p.recent) >= maxRecent {
			clear(p.recent)
		}
	}
	p.recent[k] = now
}

// since records a start and returns how long ago the one before it was.
// Forgetting is safe: a start with none before it is reported.
func (p *pipeline) since(k startKey) (time.Duration, bool) {
	now := p.now()
	last, ok := p.started[k]
	if p.started == nil || len(p.started) >= maxRecent {
		p.started = map[startKey]time.Time{}
	}
	p.started[k] = now
	return now.Sub(last), ok
}

// allow counts an alert against its limit. first is set on the first one over
// it in a window.
func (p *pipeline) allow(k rateKey) (ok, first bool) {
	now := p.now()
	r := p.rates[k]
	if now.Sub(r.since) >= rateWindow {
		r = rate{since: now}
	}
	r.n++
	if p.rates == nil || len(p.rates) >= maxRecent {
		p.rates = map[rateKey]rate{}
	}
	p.rates[k] = r
	return r.n <= maxPerWindow, r.n == maxPerWindow+1
}
