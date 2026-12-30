package sensor

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHealthcheckPrograms(t *testing.T) {
	tests := []struct {
		test []string
		want []string
	}{
		{nil, nil},
		{[]string{"NONE"}, nil},
		{[]string{"CMD", "/usr/bin/curl", "-f", "http://localhost/bash"}, []string{"curl"}},
		{[]string{"CMD", "/bin/bash", "-c", "nc -z db 5432"}, []string{"bash", "nc"}},
		{[]string{"CMD-SHELL", "curl -f http://localhost/bash || exit 1"}, []string{"sh", "curl"}},
	}
	for _, tt := range tests {
		h := newHealthcheck(tt.test, 0)
		for _, name := range []string{"sh", "bash", "curl", "nc", "wget"} {
			if got := h.runs("/usr/bin/" + name); got != slices.Contains(tt.want, name) {
				t.Errorf("%q runs %s = %v", tt.test, name, got)
			}
		}
	}
}

func TestHealthcheckStartsAreNotAFlood(t *testing.T) {
	p, store, now := newPipeline(t, true)
	p.names = &names{lookup: func(_ context.Context, id string) (containerInfo, error) {
		if id == idA {
			return containerInfo{name: "web", health: newHealthcheck([]string{"CMD-SHELL", "curl -f localhost"}, 30*time.Second)}, nil
		}
		return containerInfo{name: "other"}, nil
	}}
	start := *now
	at := func(seconds int, cgroup uint64, file string) int {
		*now = start.Add(time.Duration(seconds) * time.Second)
		before := len(store.alerts)
		p.handle(context.Background(), event(cgroup, file))
		return len(store.alerts) - before
	}
	check := func(seconds int) int { return at(seconds, cgroupA, "/bin/sh") + at(seconds, cgroupA, "/usr/bin/curl") }

	if got := check(0); got != 2 {
		t.Fatalf("first healthcheck raised %d alerts, want 2", got)
	}
	if !strings.Contains(store.alerts[0].Message, "healthcheck") {
		t.Errorf("message = %q", store.alerts[0].Message)
	}
	for s := 30; s <= 300; s += 30 {
		if got := check(s); got != 0 {
			t.Fatalf("healthcheck at %ds raised %d alerts", s, got)
		}
	}
	if got := p.counters.healthchecks.Load(); got != 20 {
		t.Errorf("counted %d healthcheck starts, want 20", got)
	}
	// A shell between two checks, late enough to pass for one, shows at the next.
	if at(325, cgroupA, "/bin/sh")+at(330, cgroupA, "/bin/sh") != 1 {
		t.Error("an extra shell late in the interval was hidden")
	}
	// One early in the interval shows at once.
	check(360)
	if at(365, cgroupA, "/bin/sh") != 1 {
		t.Error("an extra shell early in the interval was hidden")
	}
	// Programs the healthcheck does not run, and other containers, are as before.
	if at(390, cgroupA, "/usr/bin/wget") != 1 || at(420, cgroupA, "/usr/bin/wget") != 1 {
		t.Error("wget was held back")
	}
	if at(390, cgroupB, "/bin/sh") != 1 || at(420, cgroupB, "/bin/sh") != 1 {
		t.Error("a container without a healthcheck was held back")
	}
}
