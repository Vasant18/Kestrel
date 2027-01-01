package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Limits on the search for the resources of a set, like the objects of a bucket,
// that a sender may reach: names tried, pattern combinations built and steps of
// one combination.
const (
	maxNames  = 256
	maxTuples = 1024
	maxSteps  = 20000
)

// memo keeps what is asked again for many senders, and notes a limit reached.
type memo struct {
	names map[string]string // patterns to a name they all match, "" for none
	cut   bool
}

func newMemo() *memo { return &memo{names: map[string]string{}} }

// layers gives the patterns that can tell one resource of a set from another
// for an action. A name has to be in one pattern of the grants, and to get past
// a boundary or a Deny with NotResource it has to be in one of theirs too.
func (sc *scope) layers(action string, who actor) [][]string {
	list := func(statements []statement, keep func(*statement) bool) []string {
		var out []string
		for i := range statements {
			s := &statements[i]
			if matchAction(s.actions, action) == s.notAction || !keep(s) {
				continue
			}
			for _, pattern := range s.resources {
				p, _ := expand(pattern, who)
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
		return out
	}
	allows := func(s *statement) bool { return s.allow && !s.notResource }
	spares := func(s *statement) bool { return !s.allow && s.notResource }

	docs := slices.Clip(sc.identity)
	if sc.attached != nil {
		docs = append(docs, *sc.attached)
	}
	var grants []string
	for _, d := range docs {
		grants = append(grants, list(d.statements, allows)...)
	}
	layers := [][]string{grants}
	if sc.boundary != nil {
		layers = append(layers, list(sc.boundary.statements, allows))
		docs = append(docs, *sc.boundary)
	}
	for _, d := range docs {
		for i := range d.statements {
			if spared := list(d.statements[i:i+1], spares); len(spared) > 0 {
				layers = append(layers, spared)
			}
		}
	}
	return layers
}

// allows is a quick look for any Allow of the action, before names are tried.
func (sc *scope) allows(action string) bool {
	allowing := func(d *Document) bool {
		return d != nil && slices.ContainsFunc(d.statements, func(s statement) bool {
			return s.allow && matchAction(s.actions, action) != s.notAction
		})
	}
	return sc.root || allowing(sc.attached) || slices.ContainsFunc(sc.identity, func(d Document) bool { return allowing(&d) })
}

// names gives concrete resources of a set: any name, and names that the patterns
// of the policies single out, alone and together. cut says that there were more
// than are tried.
func (sc *scope) names(set, action string, who actor) (out []string, cut bool) {
	if !strings.ContainsAny(set, "*?") {
		return []string{set}, false
	}
	found := sc.found
	if found == nil {
		found = newMemo()
	}
	out = []string{instance(set)}
	seen := map[string]bool{out[0]: true}
	combined := [][]string{{set}}
	for _, layer := range sc.layers(action, who) {
		for _, tuple := range slices.Clone(combined) {
			for _, p := range layer {
				if !mayOverlap(tuple, p) {
					continue
				}
				next := append(slices.Clip(tuple), p)
				name, complete := found.witness(next)
				cut = cut || !complete
				if name == "" {
					continue
				}
				if len(combined) >= maxTuples {
					return out, true
				}
				combined = append(combined, next)
				if seen[name] {
					continue
				}
				if len(out) >= maxNames {
					return out, true
				}
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out, cut
}

// mayOverlap compares what the patterns have before their first wildcard.
func mayOverlap(tuple []string, p string) bool {
	literal := func(s string) string {
		if i := strings.IndexAny(s, "*?"); i >= 0 {
			return s[:i]
		}
		return s
	}
	y := literal(p)
	return !slices.ContainsFunc(tuple, func(q string) bool {
		x := literal(q)
		return !strings.HasPrefix(x, y) && !strings.HasPrefix(y, x)
	})
}

// witness is a name every pattern matches, or "". complete is false when the
// search was given up.
func (m *memo) witness(patterns []string) (name string, complete bool) {
	// Each pattern is quoted: a separator alone could be part of one.
	var quoted []byte
	for _, p := range patterns {
		quoted = strconv.AppendQuote(quoted, p)
	}
	key := string(quoted)
	if name, known := m.names[key]; known {
		return name, true
	}
	name, ok, complete := witness(patterns...)
	if ok && slices.ContainsFunc(patterns, func(p string) bool { return !matchARN(p, name) }) {
		ok = false
	}
	if !ok {
		name = ""
	}
	if complete {
		m.names[key] = name
	}
	return name, complete
}

// witness returns a name that all the patterns match, with probe where all leave
// the choice open. complete is false when there may be one that was not found.
func witness(patterns ...string) (name string, found, complete bool) {
	for _, p := range patterns {
		if len(p) > 2048 {
			return "", false, false
		}
	}
	at := make([]int, len(patterns)) // how far each pattern is matched
	failed := map[string]bool{}
	var out []byte
	steps := 0
	var walk func() bool
	// try moves the patterns that advance names on by one, after emit.
	try := func(emit string, advance func(int) bool) bool {
		before, length := slices.Clone(at), len(out)
		out = append(out, emit...)
		for i := range patterns {
			if advance(i) {
				at[i]++
			}
		}
		if walk() {
			return true
		}
		copy(at, before)
		out = out[:length]
		return false
	}
	walk = func() bool {
		done, stars, ended := true, true, false
		var next byte // the one character every literal asks for, if asked
		asked, clash := false, false
		for i, p := range patterns {
			if at[i] == len(p) {
				ended, stars = true, false
				continue
			}
			done = false
			switch c := p[at[i]]; c {
			case '*':
			case '?':
				stars = false
			default:
				stars = false
				clash = clash || asked && next != c
				next, asked = c, true
			}
		}
		if done {
			return true
		}
		key := make([]byte, 0, 2*len(at))
		for _, n := range at {
			key = append(key, byte(n>>8), byte(n))
		}
		if failed[string(key)] {
			return false
		}
		if steps++; steps > maxSteps {
			return false
		}
		star := func(i int) bool { return at[i] < len(patterns[i]) && patterns[i][at[i]] == '*' }
		// Every pattern takes anything here: put a name there, and let one of
		// the wildcards end.
		if stars {
			for i := range patterns {
				if try(probe, func(j int) bool { return j == i }) {
					return true
				}
			}
		} else {
			for i := range patterns {
				if star(i) && try("", func(j int) bool { return j == i }) {
					return true
				}
			}
			if !ended && !clash {
				emit := "\x01"
				if asked {
					emit = string([]byte{next})
				}
				if try(emit, func(j int) bool { return !star(j) }) {
					return true
				}
			}
		}
		failed[string(key)] = true
		return false
	}
	found = walk()
	if !found {
		return "", false, steps <= maxSteps
	}
	return string(out), true, true
}
