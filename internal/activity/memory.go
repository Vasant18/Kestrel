package activity

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	stateVersion = 1
	maxState     = 32 << 20 // bytes of a saved state
)

// memory is what has to outlive one read of the log, and one run of the
// program: watching with --once would otherwise alert again on every overlap,
// never reach a count and lose what could not be delivered.
type memory struct {
	Version int       `json:"v"`
	At      time.Time `json:"at"` // the log has been read up to here
	// Seen holds the events that matched a rule, by a hash of their id, with
	// their time in milliseconds.
	Seen map[string]int64 `json:"seen,omitempty"`
	// Horizon is set when Seen was full and the oldest were forgotten: an event
	// of that time or before that is not in Seen may have been handled.
	Horizon int64 `json:"horizon,omitempty"`
	// Counting holds, for a rule and actor, the times in seconds of the events
	// that count towards the next alert, in order.
	Counting map[string][]int64 `json:"counting,omitempty"`
	// Quiet holds the time, from and until, for which a rule that raised its
	// alert for an actor stays silent about them.
	Quiet map[string][2]int64 `json:"quiet,omitempty"`
	// Pending are the alerts that a destination has not taken yet, oldest
	// first.
	Pending []pending `json:"pending,omitempty"`

	evictions int // times Seen was full, since the program started
}

func newMemory() memory {
	return memory{Version: stateVersion, Seen: map[string]int64{}, Counting: map[string][]int64{}, Quiet: map[string][2]int64{}}
}

// readMemory reads what encode wrote. An empty text is a fresh start.
func readMemory(text string) (memory, error) {
	m := newMemory()
	if text == "" {
		return m, nil
	}
	if len(text) > maxState {
		return m, errors.New("the saved state is too large")
	}
	var saved memory
	if err := json.Unmarshal([]byte(text), &saved); err != nil || saved.Version != stateVersion {
		return m, errors.New("the saved state cannot be read")
	}
	m.At, m.Horizon = saved.At, saved.Horizon
	for id, at := range saved.Seen {
		m.see(id, time.UnixMilli(at))
	}
	for key, times := range saved.Counting {
		if len(m.Counting) < maxActors && len(times) > 0 && len(times) <= 2*maxCount {
			slices.Sort(times)
			m.Counting[key] = times
		}
	}
	for key, quiet := range saved.Quiet {
		if len(m.Quiet) < maxActors {
			m.Quiet[key] = quiet
		}
	}
	for _, p := range saved.Pending[max(0, len(saved.Pending)-maxPending):] {
		if p.Alert.Activity != nil {
			m.Pending = append(m.Pending, p)
		}
	}
	return m, nil
}

// encode writes the state. Counts are the one part that rules of a user's own
// can make very large, and are given up when the whole would not be read back.
func (m *memory) encode() (string, error) {
	data, err := json.Marshal(m)
	if err == nil && len(data) > maxState {
		m.Counting = map[string][]int64{}
		data, err = json.Marshal(m)
	}
	return string(data), err
}

// see remembers an event that matched. When there is no room, the oldest tenth
// is forgotten and the horizon says up to when.
func (m *memory) see(id string, at time.Time) {
	if len(m.Seen) >= maxSeen {
		times := make([]int64, 0, len(m.Seen))
		for _, t := range m.Seen {
			times = append(times, t)
		}
		slices.Sort(times)
		cut := times[len(times)/10]
		for id, t := range m.Seen {
			if t <= cut {
				delete(m.Seen, id)
			}
		}
		m.Horizon = max(m.Horizon, cut)
		m.evictions++
	}
	m.Seen[id] = at.UnixMilli()
}

// count adds one event of a rule and actor. fired is true when this makes count
// events within window. The pair then stays quiet about what happened from one
// window before those events until one window after them; quiet says the event
// fell into that time.
func (m *memory) count(key string, at time.Time, count int, window time.Duration) (fired, quiet bool) {
	t, span := at.Unix(), int64(window/time.Second)
	if q, ok := m.Quiet[key]; ok && t >= q[0] && t <= q[1] {
		return false, true
	}
	times, ok := m.Counting[key]
	if !ok && len(m.Counting) >= maxActors {
		evict(m.Counting, func(times []int64) int64 { return times[len(times)-1] })
	}
	i, _ := slices.BinarySearch(times, t)
	times = slices.Insert(times, i, t)
	// Logs are not read in order, so nothing is dropped for being older or
	// newer. Past the limit, what is farthest from this event goes.
	for len(times) > 2*count {
		if t-times[0] > times[len(times)-1]-t {
			times = times[1:]
		} else {
			times = times[:len(times)-1]
		}
	}
	for i := 0; i+count <= len(times); i++ {
		first, last := times[i], times[i+count-1]
		if last-first > span {
			continue
		}
		if len(m.Quiet) >= maxActors {
			evict(m.Quiet, func(q [2]int64) int64 { return q[1] })
		}
		q := [2]int64{first - span, last + span}
		m.Quiet[key] = q
		rest := slices.DeleteFunc(times, func(t int64) bool { return t >= q[0] && t <= q[1] })
		if len(rest) == 0 {
			delete(m.Counting, key)
		} else {
			m.Counting[key] = rest
		}
		return true, false
	}
	m.Counting[key] = times
	return false, false
}

// forget drops what is older than anything a later read can return.
func (m *memory) forget(before time.Time, longestWindow time.Duration) {
	for id, t := range m.Seen {
		if t < before.UnixMilli() {
			delete(m.Seen, id)
		}
	}
	counting := before.Add(-longestWindow - lateEvents).Unix()
	for key, times := range m.Counting {
		if len(times) == 0 || times[len(times)-1] < counting {
			delete(m.Counting, key)
		}
	}
	for key, q := range m.Quiet {
		if q[1] < before.Unix() {
			delete(m.Quiet, key)
		}
	}
}

// evict removes the oldest tenth of a full map, so that the cost of staying
// within a limit is not paid for every new entry.
func evict[V any](m map[string]V, age func(V) int64) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(age(m[a]), age(m[b])) })
	for _, k := range keys[:len(keys)/10+1] {
		delete(m, k)
	}
}

// pending is an alert that a destination has not taken yet.
type pending struct {
	Alert model.EnrichedAlert `json:"alert"`
	Done  []string            `json:"done,omitempty"`  // the destinations that took it
	Tries int                 `json:"tries,omitempty"` // that failed
}
