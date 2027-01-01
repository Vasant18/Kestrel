package hub

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

func nothing(_ []model.Scan, at time.Time) *graph.Evaluation {
	return &graph.Evaluation{TakenAt: at, Complete: true}
}

func tokenFor(t *testing.T, h *Hub, workspace, source string) (string, *graph.Token) {
	t.Helper()
	secret, _, err := h.CreateToken(context.Background(), workspace, source, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	k, err := h.CheckToken(context.Background(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return secret, k
}

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pushServer takes pushes as the server does, for the client's tests.
func pushServer(t *testing.T, h *Hub) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		k, err := h.CheckToken(r.Context(), secret)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		gzipped := r.Header.Get("Content-Encoding") == "gzip"
		if r.URL.Path == "/api/ingest/alerts" {
			_, err = h.IngestAlerts(r.Context(), k, r.Body, gzipped)
		} else {
			err = h.IngestScan(r.Context(), k, r.Body, gzipped)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(s.Close)
	return s
}

// What one collector saw of one resource may be more than a hub takes. The rest
// of the scan must still arrive, and say that something was cut.
func TestTheClientCutsWhatTheHubWouldRefuse(t *testing.T) {
	h, store, c := testHub(t, nothing)
	secret, _ := tokenFor(t, h, "a", "docker:h")
	client, err := NewClient(pushServer(t, h).URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	ports := make([]string, 10_002)
	for i := range ports {
		ports[i] = "0.0.0.0:10000->10000/udp"
	}
	huge := make([]string, 200)
	for i := range huge {
		huge[i] = strings.Repeat("<", 4096) // six bytes each once encoded
	}
	long := strings.Repeat("through ingress ns/x; ", 300)
	id := model.ContainerNodeID("turn")
	scan := &model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: "h"}, TakenAt: c.now(), Complete: true,
		Nodes: []model.Node{
			{ID: id, Type: model.NodeContainer, Label: long, Properties: map[string]any{
				model.PropPublishedPorts: ports, model.PropExposureReason: long, model.PropTags: []string{"a", long}}},
			{ID: model.ContainerNodeID("wide"), Type: model.NodeContainer, Properties: map[string]any{model.PropTags: huge}},
		},
		Edges: []model.Edge{{From: model.InternetID, To: id, Type: model.EdgeExposes, Properties: map[string]any{model.PropCondition: long}}},
	}
	before := jsonOf(t, scan)
	if err := client.PushScan(context.Background(), scan); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, jsonOf(t, scan)) {
		t.Error("the caller's scan was changed")
	}
	h.Wait()
	stored, err := store.LatestScans(context.Background(), "a")
	if err != nil || len(stored) != 1 {
		t.Fatal(stored, err)
	}
	got := stored[0]
	if got.Complete {
		t.Error("a scan that was cut is shown as complete")
	}
	warnings := strings.Join(got.Warnings, "\n")
	for _, want := range []string{model.PropPublishedPorts, model.PropExposureReason, model.PropTags, model.PropCondition, "label", id, "container:wide"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("no warning names %q: %s", want, warnings)
		}
	}
	p := got.Nodes[0].Properties
	if n := len(model.Strings(p, model.PropPublishedPorts)); n != 10_000 {
		t.Errorf("%d ports", n)
	}
	if len(model.String(p, model.PropExposureReason)) > 4096 || len(got.Nodes[0].Label) > 4096 {
		t.Error("a long text was not cut")
	}
}

// A push holds what the hub stores for one source; an older one must not take
// the place of a newer one.
func TestAnOlderScanIsRefused(t *testing.T) {
	h, store, c := testHub(t, nothing)
	_, k := tokenFor(t, h, "a", "aws:1")
	push := func(at time.Time) error {
		scan := model.Scan{Source: model.Source{Kind: "aws", ID: "1"}, TakenAt: at, Complete: true}
		return h.IngestScan(context.Background(), k, bytes.NewReader(jsonOf(t, scan)), false)
	}
	if err := push(c.now()); err != nil {
		t.Fatal(err)
	}
	if err := push(c.now().Add(-24 * time.Hour)); err == nil || !strings.Contains(err.Error(), "newer scan") {
		t.Errorf("a day older: %v", err)
	}
	// The same push again, after an answer that was lost, is taken.
	if err := push(c.now()); err != nil {
		t.Errorf("the same moment again: %v", err)
	}
	got, _ := store.LatestScans(context.Background(), "a")
	if len(got) != 1 || !got[0].TakenAt.Equal(c.now()) {
		t.Errorf("latest = %+v", got)
	}
}

// stalled sends nothing until it is released.
type stalled struct{ release chan struct{} }

func (s stalled) Read([]byte) (int, error) {
	<-s.release
	return 0, io.EOF
}

func TestIdleUploadsDoNotHoldUpOthers(t *testing.T) {
	h, _, c := testHub(t, nothing)
	_, evil := tokenFor(t, h, "a", "docker:evil")
	_, good := tokenFor(t, h, "b", "docker:good")
	release := make(chan struct{})
	defer close(release)
	go func() { _ = h.IngestScan(context.Background(), evil, stalled{release}, false) }()
	// More tokens sitting idle than there are pushes read at once.
	for i := range 5 {
		_, other := tokenFor(t, h, "a", fmt.Sprintf("docker:%d", i))
		go func() { _ = h.IngestScan(context.Background(), other, stalled{release}, false) }()
	}
	time.Sleep(200 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	scan := model.Scan{Source: model.Source{Kind: "docker", ID: "good"}, TakenAt: c.now(), Complete: true}
	if err := h.IngestScan(ctx, good, bytes.NewReader(jsonOf(t, scan)), false); err != nil {
		t.Error("another workspace's scan:", err)
	}
	if _, err := h.IngestAlerts(ctx, good, strings.NewReader(`{"alerts":[]}`), false); err != nil {
		t.Error("another workspace's alerts:", err)
	}
	// One token has one scan on its way at a time.
	start := time.Now()
	err := h.IngestScan(ctx, evil, strings.NewReader(`{}`), false)
	if !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
		t.Errorf("a second upload of a token: %v after %s", err, time.Since(start))
	}
}

func bigAlert(at time.Time, text int) model.EnrichedAlert {
	s := strings.Repeat("x", text)
	return model.EnrichedAlert{RuleID: "R", Severity: "LOW", Message: s, Action: s, BlastRadius: []string{s, s},
		Event: model.RuntimeEvent{Timestamp: at, Filename: s, Comm: s}}
}

func TestOneAlertIsBounded(t *testing.T) {
	h, store, c := testHub(t, nothing)
	secret, k := tokenFor(t, h, "a", "docker:h")
	big := bigAlert(c.now(), 4096) // six texts of 4 KiB
	_, err := h.IngestAlerts(context.Background(), k, bytes.NewReader(jsonOf(t, map[string]any{"alerts": []model.EnrichedAlert{big}})), false)
	var refused *Refused
	if !errors.As(err, &refused) {
		t.Errorf("an alert of 24 KiB: %v", err)
	}
	// The client makes it fit.
	client, err := NewClient(pushServer(t, h).URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	blast := big
	for range 90 {
		blast.BlastRadius = append(blast.BlastRadius, strings.Repeat("<", 4096))
	}
	if err := client.PushAlerts(context.Background(), []model.EnrichedAlert{big, blast, big}); err != nil {
		t.Fatal(err)
	}
	all, err := store.Alerts(context.Background(), "a", 0)
	if err != nil || len(all) != 3 {
		t.Fatal(len(all), err)
	}
	for _, a := range all {
		if n := len(jsonOf(t, a)); n > 16<<10 {
			t.Errorf("an alert of %d bytes was stored", n)
		}
		if a.RuleID != "R" || a.Event.Filename == "" {
			t.Errorf("an alert lost what it was about: %+v", a.RuleID)
		}
	}
}

func TestAlertsOfOneTokenAreBoundedInBytes(t *testing.T) {
	h, _, c := testHub(t, nothing)
	_, k := tokenFor(t, h, "a", "docker:h")
	// 500 alerts of 12 KiB are 6 MiB, under the count of a minute.
	body := jsonOf(t, map[string]any{"alerts": slices.Repeat([]model.EnrichedAlert{bigAlert(c.now(), 2000)}, 500)})
	push := func() error {
		_, err := h.IngestAlerts(context.Background(), k, bytes.NewReader(body), false)
		return err
	}
	if err := push(); err != nil {
		t.Fatal(err)
	}
	if err := push(); !errors.Is(err, ErrRate) {
		t.Errorf("12 MiB in one minute: %v", err)
	}
	c.advance(time.Minute)
	if err := push(); err != nil {
		t.Error("a minute later:", err)
	}
}

// otherProcess opens the database a second time, as the command line does.
func otherProcess(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func hubAt(t *testing.T, path string, judge Judge) (*Hub, *graph.Store) {
	t.Helper()
	store, err := graph.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h, err := New(Options{Store: store, Judge: judge, Log: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	return h, store
}

func TestABusyDatabaseDoesNotRefuseAToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	h, _ := hubAt(t, path, nothing)
	secret, _ := tokenFor(t, h, "a", "docker:h")
	tx, err := otherProcess(t, path).Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := h.CheckToken(context.Background(), secret); err != nil {
		t.Error("a token while another process writes:", err)
	}
}

func TestAFailedEvaluationIsTriedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	var runs atomic.Int32
	var db *sql.DB
	h, store := hubAt(t, path, func(scans []model.Scan, at time.Time) *graph.Evaluation {
		if runs.Add(1) == 2 {
			if _, err := db.Exec("DROP TRIGGER fail"); err != nil {
				t.Error(err)
			}
		}
		return nothing(scans, at)
	})
	saveScan(t, store, "a", "a", time.Now())
	db = otherProcess(t, path)
	if _, err := db.Exec("CREATE TRIGGER fail BEFORE INSERT ON evaluations BEGIN SELECT RAISE(ABORT, 'no room'); END"); err != nil {
		t.Fatal(err)
	}
	h.Evaluate("a")
	h.Wait()
	e, err := store.LatestEvaluation(context.Background(), "a")
	if err != nil || e == nil || runs.Load() != 2 {
		t.Fatalf("evaluation %v, %v after %d runs", e, err, runs.Load())
	}
	if _, failed := h.Status("a"); failed {
		t.Error("still shown as failed")
	}
}

// A scan that takes the process down when it is judged must not do so at every
// start.
func TestAnEvaluationThatNeverFinishedIsNotStartedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	entered, release := make(chan struct{}, 8), make(chan struct{})
	var stuck atomic.Bool
	stuck.Store(true)
	var runs atomic.Int32
	judge := func(scans []model.Scan, at time.Time) *graph.Evaluation {
		if stuck.Load() {
			entered <- struct{}{}
			<-release
		}
		runs.Add(1)
		e := nothing(scans, at)
		for _, s := range scans {
			e.Sources = append(e.Sources, graph.SourceState{Source: s.Source, TakenAt: s.TakenAt})
		}
		return e
	}
	// A hub that is killed while judging leaves a goroutine here and the
	// database as a killed process would.
	first, store := hubAt(t, path, judge)
	saveScan(t, store, "a", "one", time.Now())
	saveScan(t, store, "a", "two", time.Now())
	first.Evaluate("a")
	<-entered
	stuck.Store(false)
	t.Cleanup(func() { close(release); first.Wait() })

	start := func() *Hub {
		h, _ := hubAt(t, path, judge)
		h.Wait()
		return h
	}
	second := start()
	if runs.Load() != 0 {
		t.Fatal("judged again at start")
	}
	if !second.Unfinished("a") || second.Unfinished("b") {
		t.Error("it is not said which workspace was left")
	}
	// Once more: the mark stays until something changes.
	if start(); runs.Load() != 0 {
		t.Fatal("judged again at the start after that")
	}
	// `kestrel forget` takes the source out and clears the way.
	if gone, err := store.ForgetSource(context.Background(), "a", "docker:two"); err != nil || !gone {
		t.Fatal(gone, err)
	}
	if third := start(); runs.Load() != 1 || third.Unfinished("a") {
		t.Errorf("after forget: %d runs", runs.Load())
	}
}

// The next push is a reason to try again.
func TestAPushTriesAnUnfinishedWorkspaceAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	entered, release := make(chan struct{}, 8), make(chan struct{})
	var stuck atomic.Bool
	stuck.Store(true)
	var runs atomic.Int32
	judge := func(scans []model.Scan, at time.Time) *graph.Evaluation {
		if stuck.Load() {
			entered <- struct{}{}
			<-release
		}
		runs.Add(1)
		return nothing(scans, at)
	}
	first, store := hubAt(t, path, judge)
	saveScan(t, store, "a", "one", time.Now())
	first.Evaluate("a")
	<-entered
	stuck.Store(false)
	t.Cleanup(func() { close(release); first.Wait() })

	second, _ := hubAt(t, path, judge)
	_, k := tokenFor(t, second, "a", "docker:one")
	scan := model.Scan{Source: model.Source{Kind: "docker", ID: "one"}, TakenAt: time.Now(), Complete: true}
	if err := second.IngestScan(context.Background(), k, bytes.NewReader(jsonOf(t, scan)), false); err != nil {
		t.Fatal(err)
	}
	second.Wait()
	if runs.Load() != 1 || second.Unfinished("a") {
		t.Errorf("%d runs, unfinished %v", runs.Load(), second.Unfinished("a"))
	}
}

// trickle sends one byte now and then, without end.
type trickle struct{}

func (trickle) Read(p []byte) (int, error) {
	time.Sleep(20 * time.Millisecond)
	p[0] = ' '
	return 1, nil
}

// silent sends nothing, and gives up when the deadline it was given passes, as a
// connection does.
type silent struct{ deadline chan time.Time }

func (s silent) SetReadDeadline(at time.Time) error {
	select {
	case s.deadline <- at:
	default:
	}
	return nil
}

func (s silent) Read([]byte) (int, error) {
	time.Sleep(time.Until(<-s.deadline))
	return 0, os.ErrDeadlineExceeded
}

func TestAnUploadMustKeepComing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	store, err := graph.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h, err := New(Options{Store: store, Judge: nothing, Log: func(string, ...any) {},
		Limits: Limits{UploadGrace: 200 * time.Millisecond, UploadRate: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	_, k := tokenFor(t, h, "a", "docker:h")
	for name, body := range map[string]io.Reader{"trickled": trickle{}, "silent": silent{make(chan time.Time, 1)}} {
		done := make(chan error, 1)
		go func() { done <- h.IngestScan(context.Background(), k, body, false) }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrSlow) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still waiting", name)
		}
	}
	// A large body that keeps coming is not cut off, and nothing is left beside
	// the database.
	scan := model.Scan{Source: model.Source{Kind: "docker", ID: "h"}, TakenAt: time.Now(), Complete: true}
	for i := range 3000 {
		scan.Warnings = append(scan.Warnings, fmt.Sprintf("%d %s", i, strings.Repeat("w", 1000)))
	}
	if err := h.IngestScan(context.Background(), k, bytes.NewReader(jsonOf(t, scan)), false); err != nil {
		t.Error(err)
	}
	h.Wait()
	left, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range left {
		if !strings.HasPrefix(f.Name(), "hub.db") {
			t.Errorf("left beside the database: %s", f.Name())
		}
	}
}

func TestAFaultIsNotTriedAgainAndCloseDoesNotWaitForARetry(t *testing.T) {
	var runs atomic.Int32
	h, store, c := testHub(t, func([]model.Scan, time.Time) *graph.Evaluation {
		runs.Add(1)
		panic("broken rules")
	})
	saveScan(t, store, "a", "a", c.now())
	h.Evaluate("a")
	start := time.Now()
	h.Wait()
	if runs.Load() != 1 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("%d runs in %s", runs.Load(), time.Since(start))
	}
	if h.Unfinished("a") {
		t.Error("a fault that was caught left the workspace marked")
	}
	if left, err := store.Judging(context.Background()); err != nil || len(left) != 0 {
		t.Error("marks left:", left, err)
	}

	path := filepath.Join(t.TempDir(), "hub.db")
	busy, store2 := hubAt(t, path, nothing)
	saveScan(t, store2, "a", "a", time.Now())
	if _, err := otherProcess(t, path).Exec("CREATE TRIGGER fail BEFORE INSERT ON evaluations BEGIN SELECT RAISE(ABORT, 'no room'); END"); err != nil {
		t.Fatal(err)
	}
	busy.Evaluate("a")
	time.Sleep(200 * time.Millisecond)
	start = time.Now()
	busy.Close()
	if time.Since(start) > 500*time.Millisecond {
		t.Errorf("Close waited %s", time.Since(start))
	}
}

// What a token may not send in one go it may not send a part at a time either,
// and alerts that are refused for their size do not use up its number.
func TestRefusedBytesDoNotCountAsAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	store, err := graph.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h, err := New(Options{Store: store, Judge: nothing, Limits: Limits{AlertsPerMinute: 3, AlertBytesPerMinute: 2000}})
	if err != nil {
		t.Fatal(err)
	}
	_, k := tokenFor(t, h, "a", "docker:h")
	push := func(text, n int) error {
		body := jsonOf(t, map[string]any{"alerts": slices.Repeat([]model.EnrichedAlert{bigAlert(time.Time{}, text)}, n)})
		_, err := h.IngestAlerts(context.Background(), k, bytes.NewReader(body), false)
		return err
	}
	if err := push(500, 1); !errors.Is(err, ErrRate) { // 3000 bytes
		t.Fatal(err)
	}
	if err := push(1, 3); err != nil {
		t.Error("the refused alert was counted:", err)
	}
}

// What went wrong inside the hub is for its log, not for whoever reads the
// workspace.
func TestTheReasonOfAStorageFaultIsNotRepeated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.db")
	h, store := hubAt(t, path, nothing)
	_, k := tokenFor(t, h, "a", "docker:h")
	if _, err := otherProcess(t, path).Exec("CREATE TRIGGER fail BEFORE INSERT ON scans BEGIN SELECT RAISE(ABORT, 'inner words'); END"); err != nil {
		t.Fatal(err)
	}
	scan := model.Scan{Source: model.Source{Kind: "docker", ID: "h"}, TakenAt: time.Now(), Complete: true}
	if err := h.IngestScan(context.Background(), k, bytes.NewReader(jsonOf(t, scan)), false); err == nil {
		t.Fatal("stored")
	}
	got, err := store.PushFailures(context.Background(), "a")
	if err != nil || len(got) != 1 || got[0].Kind != graph.PushScan || got[0].Source != "docker:h" || got[0].Reason != "the hub could not store it" {
		t.Errorf("%+v, %v", got, err)
	}
}
