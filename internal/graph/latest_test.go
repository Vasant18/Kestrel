package graph

import (
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// A scan that was taken earlier does not take the place of a later one, however
// late it arrives. This is the local database as much as a hub's.
func TestTheNewestScanIsTheLatest(t *testing.T) {
	s := open(t, dbPath(t))
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	put := func(when time.Time, label string) {
		t.Helper()
		save(t, s, "w", &model.Scan{Source: model.Source{Kind: model.SourceAWS, ID: "1", Label: label}, TakenAt: when, Complete: true})
	}
	newest := func(want string) {
		t.Helper()
		scans := latest(t, s, "w")
		if len(scans) != 1 || scans[0].Source.Label != want {
			t.Errorf("latest = %+v, want %q", scans, want)
		}
	}
	put(base, "first")
	put(base.Add(-24*time.Hour), "a day older")
	newest("first")
	// Of two taken at the same moment, the one saved later stands.
	put(base, "same moment again")
	newest("same moment again")
	// Parts of a second are ordered as times, not as text.
	put(base.Add(500*time.Millisecond), "half a second later")
	newest("half a second later")
	put(base, "the whole second")
	newest("half a second later")
	// Old ones do not push the newest out of what is kept.
	for range 2 * keepScans {
		put(base.Add(-time.Hour), "old")
	}
	newest("half a second later")
	// A scan dated ahead of the clock does not hide the ones that follow.
	put(time.Now().Add(365*24*time.Hour), "the clock was wrong")
	put(time.Now(), "now")
	newest("now")
}

// The sentence a reader is given later is the one an evaluation writes itself,
// so that it can be replaced and is not there twice.
func TestTheAgeSentenceIsTheEvaluations(t *testing.T) {
	taken := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	source := model.Source{Kind: model.SourceAWS, ID: "1", Label: "prod"}
	scan := model.Scan{Source: source, TakenAt: taken, Complete: true}
	judged := taken.Add(8 * 24 * time.Hour)
	_, e := Judge([]model.Scan{scan}, ruleSet(t, `runtime_rules: [{id: R, severity: LOW, title: t, match_binaries: [sh]}]`), judged)
	if e.Complete || len(e.Warnings) != 1 {
		t.Fatalf("evaluation %+v", e)
	}
	same, old := WithAge(e.Warnings, e.Sources, judged)
	if !old || !slices.Equal(same, e.Warnings) {
		t.Errorf("the same day: %q and %q", same, e.Warnings)
	}
	later, _ := WithAge(append([]string{"kept"}, e.Warnings...), e.Sources, judged.Add(2*24*time.Hour))
	if !slices.Equal(later, []string{"aws prod was last scanned 10 days ago", "kept"}) {
		t.Errorf("later: %q", later)
	}
	if got, old := WithAge(nil, e.Sources, taken.Add(7*24*time.Hour)); old || got != nil {
		t.Errorf("after seven days: %q", got)
	}
}

// A collector may stop short without saying why; that is still not clean.
func TestIncompleteScanIsNotComplete(t *testing.T) {
	at := time.Now()
	scan := model.Scan{Source: model.Source{Kind: model.SourceAWS, ID: "1"}, TakenAt: at}
	set := ruleSet(t, `runtime_rules: [{id: R, severity: LOW, title: t, match_binaries: [sh]}]`)
	if _, e := Judge([]model.Scan{scan}, set, at); e.Complete {
		t.Errorf("complete, warnings %q", e.Warnings)
	}
	scan.Complete = true
	if _, e := Judge([]model.Scan{scan}, set, at); !e.Complete {
		t.Errorf("incomplete, warnings %q", e.Warnings)
	}
}
