package sensor

import (
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// defaultHealthInterval is Docker's, used when a healthcheck names none.
const defaultHealthInterval = 30 * time.Second

// healthcheck is what Docker starts in a container by itself, over and over.
type healthcheck struct {
	programs []string
	every    time.Duration
}

// newHealthcheck reads the Test and Interval of a container's configuration.
func newHealthcheck(test []string, every time.Duration) healthcheck {
	if len(test) < 2 {
		return healthcheck{}
	}
	if every <= 0 {
		every = defaultHealthInterval
	}
	h := healthcheck{every: every}
	switch test[0] {
	case "CMD-SHELL":
		h.programs = append([]string{"sh"}, words(test[1])...)
	case "CMD":
		program := path.Base(test[1])
		h.programs = []string{program}
		if slices.Contains([]string{"sh", "bash", "dash", "zsh", "ash"}, program) {
			h.programs = append(h.programs, words(strings.Join(test[2:], " "))...)
		}
	}
	return h
}

// words returns the names in a shell command that could be programs.
func words(command string) []string {
	fields := strings.FieldsFunc(command, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(";|&()<>`$\"'", r)
	})
	var out []string
	for _, f := range fields {
		if !strings.Contains(f, "://") {
			out = append(out, path.Base(f))
		}
	}
	return out
}

func (h healthcheck) runs(filename string) bool {
	return slices.Contains(h.programs, path.Base(filename))
}

// onSchedule reports whether a start this long after the one before it can be
// the healthcheck's. Any other start in between leaves at least one of the two
// gaps short, so it is still reported.
func (h healthcheck) onSchedule(gap time.Duration) bool {
	return gap >= h.every*3/4
}
