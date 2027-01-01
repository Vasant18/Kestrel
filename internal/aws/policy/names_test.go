package policy

import (
	"slices"
	"testing"
)

// A policy can hold any byte, also NUL, so no byte of a pattern may stand for
// something else in the search.
func TestWitnessAgainstEveryShortString(t *testing.T) {
	// All patterns of up to two of these, and all strings long enough to match
	// any three of them that can be matched at once.
	words := func(alphabet string, length int) []string {
		out := []string{""}
		for first, i := 0, 0; i < length; i++ {
			end := len(out)
			for _, w := range out[first:end] {
				for _, c := range []byte(alphabet) {
					out = append(out, w+string([]byte{c}))
				}
			}
			first = end
		}
		return out
	}
	patterns := words("a\x00*?", 2)
	values := words("a\x00\x01", 4)
	for _, a := range patterns {
		for _, b := range patterns {
			for _, c := range patterns {
				all := func(v string) bool { return glob(a, v) && glob(b, v) && glob(c, v) }
				name, found, complete := witness(a, b, c)
				if !complete || found != slices.ContainsFunc(values, all) || found && !all(name) {
					t.Fatalf("witness(%q, %q, %q) = %q, %v, %v", a, b, c, name, found, complete)
				}
			}
		}
	}
}

func TestRememberedNamesAreNotMixedUp(t *testing.T) {
	m := newMemo()
	m.witness([]string{"a*", "*", "*"})
	if name, _ := m.witness([]string{"a*", "*\x00*"}); !glob("*\x00*", name) {
		t.Errorf("the name %q kept for other patterns was given", name)
	}
}
