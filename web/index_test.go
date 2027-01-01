package web

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// palette reads the colour variables of one block of the style sheet.
func palette(t *testing.T, block string) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, m := range regexp.MustCompile(`--([a-z]+): #([0-9a-f]{6})`).FindAllStringSubmatch(block, -1) {
		var channels [3]float64
		for i := range channels {
			v, err := strconv.ParseUint(m[2][2*i:2*i+2], 16, 8)
			if err != nil {
				t.Fatal(err)
			}
			c := float64(v) / 255
			if c <= 0.04045 {
				channels[i] = c / 12.92
			} else {
				channels[i] = math.Pow((c+0.055)/1.055, 2.4)
			}
		}
		out[m[1]] = 0.2126*channels[0] + 0.7152*channels[1] + 0.0722*channels[2]
	}
	return out
}

func contrast(a, b float64) float64 {
	return (max(a, b) + 0.05) / (min(a, b) + 0.05)
}

// Text needs 4.5 to 1 against every ground it is drawn on, and the edge of a
// control or the focus ring 3 to 1 (WCAG 2.1 AA).
func TestContrast(t *testing.T) {
	page := string(Index)
	light, rest, found := strings.Cut(page, "@media (prefers-color-scheme: dark)")
	dark, _, closed := strings.Cut(rest, "* {")
	if !found || !closed {
		t.Fatal("the two palettes were not found")
	}
	for name, block := range map[string]string{"light": light, "dark": dark} {
		p := palette(t, block)
		if len(p) < 13 {
			t.Fatalf("%s: %d colours", name, len(p))
		}
		for _, ground := range []string{"bg", "card", "soft"} {
			for _, text := range []string{"text", "muted", "critical", "high", "medium", "low", "ok"} {
				if got := contrast(p[text], p[ground]); got < 4.5 {
					t.Errorf("%s: %s on %s is %.2f", name, text, ground, got)
				}
			}
			for _, edge := range []string{"control", "focus"} {
				if got := contrast(p[edge], p[ground]); got < 3 {
					t.Errorf("%s: %s on %s is %.2f", name, edge, ground, got)
				}
			}
		}
	}
}

// The page builds what it shows with text and SVG elements, and asks nobody else
// for anything.
func TestNoMarkupAndNoOutsideRequests(t *testing.T) {
	page := string(Index)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
		"DOMParser", "createContextualFragment", " style=", `"style"`, "https://", "//cdn", "@import", "url(", "<link rel=\"stylesheet", "<img", "<iframe"} {
		if strings.Contains(page, banned) {
			t.Errorf("the page holds %q", banned)
		}
	}
	if got := strings.Count(page, "http://"); got != 1 {
		t.Errorf("%d addresses; only the SVG namespace is expected", got)
	}
}
