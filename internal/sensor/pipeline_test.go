package sensor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type memoryStore struct {
	alerts []model.EnrichedAlert
}

func (s *memoryStore) Latest(context.Context) (time.Time, []model.Node, []model.Edge, error) {
	return time.Unix(1, 0), []model.Node{{ID: model.ContainerNodeID(idA), Type: model.NodeContainer,
		Properties: map[string]any{model.PropIsRoot: true, model.PropCVEScan: model.CVEScanOK}}}, nil, nil
}

func (s *memoryStore) SaveAlert(_ context.Context, a model.EnrichedAlert) error {
	s.alerts = append(s.alerts, a)
	return nil
}

const (
	cgroupA = 10
	cgroupB = 11
	cgroupH = 12
)

func newPipeline(t *testing.T, containersOnly bool) (*pipeline, *memoryStore, *time.Time) {
	t.Helper()
	set, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{}
	enr := &enricher{store: store}
	if err := enr.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	p := &pipeline{
		rules:          set,
		containersOnly: containersOnly,
		resolve: func(cgroup uint64, _ uint32) (string, bool) {
			switch cgroup {
			case cgroupA:
				return idA, true
			case cgroupB:
				return idB, true
			case cgroupH:
				return "", true
			}
			return "", false
		},
		names: &names{lookup: func(_ context.Context, id string) (containerInfo, error) {
			if id == idA {
				return containerInfo{name: "web\x1b[31m"}, nil
			}
			return containerInfo{}, errors.New("gone")
		}},
		enricher: enr,
		counters: &counters{},
		log:      &logger{w: io.Discard},
		now:      func() time.Time { return now },
	}
	return p, store, &now
}

func event(cgroup uint64, filename string) model.RuntimeEvent {
	return model.RuntimeEvent{CgroupID: cgroup, Filename: filename, Comm: filename[strings.LastIndex(filename, "/")+1:]}
}

func TestPipeline(t *testing.T) {
	tests := []struct {
		name           string
		containersOnly bool
		events         []model.RuntimeEvent
		wantContainers []string
		wantRadius     []string // of the first alert
		unidentified   uint64
		suppressed     uint64
	}{
		{name: "no rule", containersOnly: true, events: []model.RuntimeEvent{event(cgroupA, "/bin/ls")}},
		{
			name: "container", containersOnly: true,
			events:         []model.RuntimeEvent{event(cgroupA, "/bin/sh")},
			wantContainers: []string{idA}, wantRadius: []string{TagRoot},
		},
		{
			name: "container not in the scan", containersOnly: true,
			events:         []model.RuntimeEvent{event(cgroupB, "/bin/sh")},
			wantContainers: []string{idB}, wantRadius: []string{TagNotScanned},
		},
		{
			name: "host and unknown are left out", containersOnly: true,
			events:       []model.RuntimeEvent{event(cgroupH, "/bin/sh"), event(99, "/bin/sh")},
			unidentified: 1,
		},
		{
			name:           "host kept",
			events:         []model.RuntimeEvent{event(cgroupH, "/bin/sh")},
			wantContainers: []string{""}, wantRadius: []string{},
		},
		{
			name: "repeats", containersOnly: true,
			events: []model.RuntimeEvent{
				event(cgroupA, "/bin/sh"), event(cgroupA, "/bin/sh"),
				event(cgroupB, "/bin/sh"), event(cgroupA, "/bin/bash"),
			},
			wantContainers: []string{idA, idB, idA}, wantRadius: []string{TagRoot},
			suppressed: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, store, _ := newPipeline(t, tt.containersOnly)
			for _, ev := range tt.events {
				p.handle(context.Background(), ev)
			}
			if len(store.alerts) != len(tt.wantContainers) {
				t.Fatalf("got %d alerts, want %d", len(store.alerts), len(tt.wantContainers))
			}
			for i, a := range store.alerts {
				if a.Event.ContainerID != tt.wantContainers[i] {
					t.Errorf("alert %d container = %q, want %q", i, a.Event.ContainerID, tt.wantContainers[i])
				}
				if strings.ContainsRune(a.Message, '\x1b') {
					t.Errorf("control character in message %q", a.Message)
				}
			}
			if len(store.alerts) > 0 && strings.Join(store.alerts[0].BlastRadius, ",") != strings.Join(tt.wantRadius, ",") {
				t.Errorf("radius = %v, want %v", store.alerts[0].BlastRadius, tt.wantRadius)
			}
			if got := p.counters.unidentified.Load(); got != tt.unidentified {
				t.Errorf("unidentified = %d, want %d", got, tt.unidentified)
			}
			if got := p.counters.suppressed.Load(); got != tt.suppressed {
				t.Errorf("suppressed = %d, want %d", got, tt.suppressed)
			}
		})
	}
}

func TestRepeatWindowEnds(t *testing.T) {
	p, store, now := newPipeline(t, true)
	for _, step := range []time.Duration{0, 6 * time.Second, 5 * time.Second} {
		*now = now.Add(step)
		p.handle(context.Background(), event(cgroupA, "/bin/sh"))
	}
	if len(store.alerts) != 2 {
		t.Errorf("got %d alerts, want 2", len(store.alerts))
	}
}

type blockedNotifier struct{ release chan struct{} }

func (n blockedNotifier) SendFindings(context.Context, []model.Finding) error { return nil }

func (n blockedNotifier) SendAlert(context.Context, model.EnrichedAlert) error {
	<-n.release
	return nil
}

func TestSlowNotifierDoesNotStall(t *testing.T) {
	p, store, now := newPipeline(t, true)
	n := blockedNotifier{release: make(chan struct{})}
	s := startSender(n, p.counters, p.log)
	p.senders = []*sender{s}

	const events = queueLength + 20
	for range events {
		*now = now.Add(repeatWindow)
		p.handle(context.Background(), event(cgroupA, "/bin/sh"))
	}
	if len(store.alerts) != events {
		t.Errorf("saved %d alerts, want %d", len(store.alerts), events)
	}
	if p.counters.queueDropped.Load() == 0 {
		t.Error("no drop was counted")
	}
	if !strings.Contains(p.counters.summary(3), "3 kernel events lost") {
		t.Errorf("summary = %q", p.counters.summary(3))
	}
	close(n.release)
	s.close()
}

func TestStuckNotifierDoesNotStopShutdown(t *testing.T) {
	p, _, _ := newPipeline(t, true)
	n := blockedNotifier{release: make(chan struct{})}
	defer close(n.release)
	s := startSender(n, p.counters, p.log)
	s.drain = 10 * time.Millisecond
	s.queue <- model.EnrichedAlert{}
	closed := make(chan struct{})
	go func() { s.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not give up")
	}
}

func TestCanTrace(t *testing.T) {
	tests := []struct {
		name, status string
		want         bool
	}{
		{"root", "Name:\tk\nCapEff:\t000001ffffffffff\n", true},
		{"BPF and PERFMON", "CapEff:\t000000c000000000\n", true},
		{"BPF alone", "CapEff:\t0000008000000000\n", false},
		{"none", "CapEff:\t0000000000000000\n", false},
		{"no line", "Name:\tk\n", false},
		{"garbage", "CapEff:\tzz\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := canTrace(tt.status); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewNamesDoNotFloodAlerts(t *testing.T) {
	p, store, now := newPipeline(t, true)
	var log strings.Builder
	p.log = &logger{w: &log}
	start := func(cgroup uint64, file string) int {
		before := len(store.alerts)
		p.handle(context.Background(), event(cgroup, file))
		return len(store.alerts) - before
	}
	raised := 0
	for i := range 100 {
		raised += start(cgroupA, fmt.Sprintf("/tmp/%d/sh", i))
	}
	if raised != maxPerWindow || p.counters.limited.Load() != 100-maxPerWindow {
		t.Errorf("raised %d, limited %d", raised, p.counters.limited.Load())
	}
	if n := strings.Count(log.String(), "counted, not reported"); n != 1 {
		t.Errorf("the limit was logged %d times: %s", n, log.String())
	}
	if start(cgroupA, "/usr/bin/curl") != 1 {
		t.Error("another rule was held back")
	}
	if start(cgroupB, "/bin/sh") != 1 {
		t.Error("another container was held back")
	}
	*now = now.Add(rateWindow)
	if start(cgroupA, "/bin/sh") != 1 {
		t.Error("the limit did not end")
	}
}
