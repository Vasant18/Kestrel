package hub

import (
	"sync"
	"time"
)

const maxKeys = 100_000

// meter counts what each key did in the last while.
type meter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	used   map[string][]charge
}

type charge struct {
	at time.Time
	n  int
}

func newMeter(limit int, window time.Duration) *meter {
	return &meter{limit: limit, window: window, used: map[string][]charge{}}
}

// take adds n for a key and reports whether that stays within the limit. A
// refused call adds nothing.
func (m *meter) take(key string, n int, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := m.live(key, now)
	if _, known := m.used[key]; !known && len(m.used) >= maxKeys {
		for k := range m.used {
			m.live(k, now)
		}
		if len(m.used) >= maxKeys {
			return false
		}
	}
	if sum+n > m.limit {
		return false
	}
	m.used[key] = append(m.used[key], charge{now, n})
	return true
}

// back undoes the newest charge of a key.
func (m *meter) back(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.used[key]; len(c) > 1 {
		m.used[key] = c[:len(c)-1]
	} else {
		delete(m.used, key)
	}
}

func (m *meter) live(key string, now time.Time) int {
	all := m.used[key]
	sum, keep := 0, all[:0]
	for _, c := range all {
		if now.Sub(c.at) < m.window {
			keep = append(keep, c)
			sum += c.n
		}
	}
	if len(keep) == 0 {
		delete(m.used, key)
	} else {
		m.used[key] = keep
	}
	return sum
}

// Limiter allows a number of failures in a window for each key: an address, a
// user name. An attempt is charged before it is judged, so that many at once can
// not all be judged; one that succeeds is given back.
type Limiter struct{ m *meter }

// NewLimiter allows limit failures in window.
func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{newMeter(limit, window)}
}

// Attempt charges one failure to the key, and reports false when there is none
// left.
func (l *Limiter) Attempt(key string, now time.Time) bool { return l.m.take(key, 1, now) }

// Succeeded gives the charge of an attempt back.
func (l *Limiter) Succeeded(key string) { l.m.back(key) }
