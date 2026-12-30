// Package sanitize cleans text an attacker may have written before it is shown.
package sanitize

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text returns s on one line with control, format and invalid characters
// replaced by '?', cut to at most max runes ("..." marks a cut). Format
// characters include the bidirectional overrides and zero-width characters.
func Text(s string, max int) string {
	if max <= 0 {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			return b.String() + "..."
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
