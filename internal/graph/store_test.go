package graph

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

var ctx = context.Background()

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func dbPath(t *testing.T) string { return filepath.Join(t.TempDir(), "k.db") }

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func raw(t *testing.T, path, statements string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statements); err != nil {
		t.Fatal(err)
	}
}

func dockerScan(id string, nodes ...model.Node) *model.Scan {
	return &model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: id, Label: id}, TakenAt: at, Complete: true, Nodes: nodes}
}

func save(t *testing.T, s *Store, workspace string, scan *model.Scan) {
	t.Helper()
	if err := s.SaveScan(ctx, workspace, scan); err != nil {
		t.Fatal(err)
	}
}

func latest(t *testing.T, s *Store, workspace string) []model.Scan {
	t.Helper()
	scans, err := s.LatestScans(ctx, workspace)
	if err != nil {
		t.Fatal(err)
	}
	return scans
}

func TestRoundTrip(t *testing.T) {
	s := open(t, dbPath(t))
	if got := latest(t, s, "w"); got != nil {
		t.Fatalf("empty store: %v", got)
	}
	if e, err := s.LatestEvaluation(ctx, "w"); e != nil || err != nil {
		t.Fatalf("empty store: %v, %v", e, err)
	}
	var h host
	p := exposedRoot("failed")
	p[model.PropPublishedPorts] = []string{"0.0.0.0:8081->80/tcp"}
	c := h.container("a", "web", p)
	h.cve(c, "CVE-1", "CRITICAL", "openssl")
	scan := h.scan("w")
	save(t, s, "w", &scan)
	_, want := Judge([]model.Scan{scan}, defaults(t), at)
	if err := s.SaveEvaluation(ctx, "w", want); err != nil {
		t.Fatal(err)
	}

	scans := latest(t, s, "w")
	if len(scans) != 1 || scans[0].Source != scan.Source || scans[0].Complete || !scans[0].TakenAt.Equal(at) ||
		!reflect.DeepEqual(scans[0].Warnings, scan.Warnings) || !reflect.DeepEqual(scans[0].Edges, scan.Edges) {
		t.Errorf("got %+v\nwant %+v", scans, scan)
	}
	// A reloaded graph must be judged the same way as the one first built.
	_, again := Judge(scans, defaults(t), at)
	for i := range again.Findings {
		again.Findings[i].FirstSeen = at
	}
	if len(want.Findings) != 1 || !reflect.DeepEqual(again.Findings, want.Findings) || again.Complete {
		t.Errorf("judged again: %+v, complete %v", again.Findings, again.Complete)
	}

	got, err := s.LatestEvaluation(ctx, "w")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || got.ID == 0 {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestEachSourceKeepsItsNewestScans(t *testing.T) {
	s := open(t, dbPath(t))
	other := dockerScan("other", model.Node{ID: "o"})
	save(t, s, "w", other)
	save(t, s, "elsewhere", dockerScan("one", model.Node{ID: "e"}))
	for i := range keepScans + 3 {
		save(t, s, "w", dockerScan("one", model.Node{ID: fmt.Sprint(i)}))
	}
	scans := latest(t, s, "w")
	if len(scans) != 2 || scans[0].Nodes[0].ID != fmt.Sprint(keepScans+2) || scans[1].Nodes[0].ID != "o" {
		t.Errorf("scans = %+v", scans)
	}
	for _, table := range []string{"scans", "nodes"} {
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != keepScans+2 {
			t.Errorf("%s holds %d rows, %v", table, n, err)
		}
	}
	if gone, err := s.ForgetSource(ctx, "w", other.Source.Key()); !gone || err != nil {
		t.Errorf("ForgetSource = %v, %v", gone, err)
	}
	if gone, err := s.ForgetSource(ctx, "w", other.Source.Key()); gone || err != nil {
		t.Errorf("ForgetSource again = %v, %v", gone, err)
	}
	if len(latest(t, s, "w")) != 1 || len(latest(t, s, "elsewhere")) != 1 {
		t.Error("the wrong source was forgotten")
	}
	if got, err := s.Workspaces(ctx); err != nil || !reflect.DeepEqual(got, []string{"elsewhere", "w"}) {
		t.Errorf("Workspaces = %v, %v", got, err)
	}
}

func TestFindingsKeepWhenTheyWereFirstSeen(t *testing.T) {
	s := open(t, dbPath(t))
	day := func(n int) time.Time { return at.AddDate(0, 0, n) }
	evaluate := func(workspace string, when time.Time, ids ...string) *Evaluation {
		t.Helper()
		e := &Evaluation{TakenAt: when}
		for _, id := range ids {
			e.Findings = append(e.Findings, model.Finding{ID: id})
		}
		if err := s.SaveEvaluation(ctx, workspace, e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	evaluate("w", day(0), "a", "b")
	evaluate("elsewhere", day(1), "a")
	e := evaluate("w", day(2), "a", "c")
	if !e.Findings[0].FirstSeen.Equal(day(0)) || !e.Findings[1].FirstSeen.Equal(day(2)) {
		t.Errorf("findings = %+v", e.Findings)
	}
	if len(e.Resolved) != 1 || e.Resolved[0].ID != "b" {
		t.Errorf("resolved = %+v", e.Resolved)
	}
	// One that comes back is new.
	e = evaluate("w", day(3), "a", "b", "c")
	if !e.Findings[1].FirstSeen.Equal(day(3)) || len(e.Resolved) != 0 {
		t.Errorf("evaluation = %+v", e)
	}
	for range keepEvaluations + 3 {
		evaluate("w", day(4), "a")
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM evaluations WHERE workspace = 'w'").Scan(&n); err != nil || n != keepEvaluations {
		t.Errorf("%d evaluations are kept, %v", n, err)
	}
	if got, _ := s.LatestEvaluation(ctx, "elsewhere"); got == nil || len(got.Findings) != 1 {
		t.Errorf("another workspace's evaluation = %+v", got)
	}
}

func TestCursors(t *testing.T) {
	s := open(t, dbPath(t))
	for _, value := range []string{"", "one", "two"} {
		if value != "" {
			if err := s.SetCursor(ctx, "w", "aws:1", "us-east-1", value); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.Cursor(ctx, "w", "aws:1", "us-east-1"); got != value || err != nil {
			t.Errorf("Cursor = %q, %v; want %q", got, err, value)
		}
	}
	if got, _ := s.Cursor(ctx, "other", "aws:1", "us-east-1"); got != "" {
		t.Errorf("another workspace's cursor = %q", got)
	}
}

const versionOne = `
CREATE TABLE snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, taken_at TEXT NOT NULL, complete INTEGER NOT NULL, warnings TEXT NOT NULL);
CREATE TABLE nodes (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE edges (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE findings (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
INSERT INTO snapshots VALUES (4, '2026-01-01T00:00:00Z', 1, 'null'), (5, '2026-01-02T00:00:00Z', 0, '["w"]');
INSERT INTO nodes VALUES (4, 0, '{"id":"old"}'), (5, 0, '{"id":"container:c1","type":"CONTAINER","label":"web"}');
INSERT INTO edges VALUES (5, 0, '{"from":"internet","to":"container:c1","type":"EXPOSES"}');
INSERT INTO findings VALUES (4, 0, '{"id":"T:1","path":["internet","container:c1"]}'), (4, 1, '{"id":"T:2"}'),
	(5, 0, '{"id":"T:1","path":["internet","container:c1"]}');
INSERT INTO alerts VALUES (7, '{"rule_id":"A"}'), (9, '{"rule_id":"B"}');
PRAGMA user_version = 1;`

func TestUpgradeFromVersionOne(t *testing.T) {
	path := dbPath(t)
	raw(t, path, versionOne)
	s := open(t, path)
	scans := latest(t, s, DefaultWorkspace)
	if len(scans) != 1 || scans[0].Source.Kind != model.SourceDocker || scans[0].Complete ||
		len(scans[0].Nodes) != 1 || scans[0].Nodes[0].Label != "web" || len(scans[0].Edges) != 1 ||
		!reflect.DeepEqual(scans[0].Warnings, []string{"w"}) {
		t.Errorf("scans = %+v", scans)
	}
	e, err := s.LatestEvaluation(ctx, DefaultWorkspace)
	if err != nil {
		t.Fatal(err)
	}
	if e.Complete || len(e.Findings) != 1 || e.Findings[0].FirstSeen.Day() != 1 || e.Findings[0].Resource != "container:c1" ||
		len(e.Resolved) != 1 || e.Resolved[0].ID != "T:2" {
		t.Errorf("evaluation = %+v", e)
	}
	alerts, err := s.Alerts(ctx, DefaultWorkspace, 0)
	if err != nil || len(alerts) != 2 || alerts[0].RuleID != "B" {
		t.Errorf("alerts = %+v, %v", alerts, err)
	}
	s.Close()
	s = open(t, path) // the second time it is a database of this version

	// The host is the same one, whose id was not known then.
	save(t, s, DefaultWorkspace, dockerScan("real"))
	if scans := latest(t, s, DefaultWorkspace); len(scans) != 1 || scans[0].Source.ID != "real" {
		t.Errorf("after a new scan: %+v", scans)
	}
}

func TestAFailedUpgradeChangesNothing(t *testing.T) {
	path := dbPath(t)
	raw(t, path, versionOne+"INSERT INTO findings VALUES (5, 1, 'not JSON');")
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("opened")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, findings int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 1 {
		t.Errorf("version %d, %v", version, err)
	}
	if err := db.QueryRow("SELECT count(*) FROM findings WHERE snapshot_id > 0").Scan(&findings); err != nil || findings != 4 {
		t.Errorf("%d findings, %v", findings, err)
	}
}

func TestAlerts(t *testing.T) {
	s := open(t, dbPath(t))
	s.maxAlerts = 3
	for i := range 5 {
		a := model.EnrichedAlert{RuleID: fmt.Sprint(i), Severity: "HIGH", BlastRadius: []string{"ROOT"},
			Event: model.RuntimeEvent{Timestamp: at, PID: 7, CgroupID: 1<<63 + 1}}
		if err := s.SaveAlert(ctx, "w", a); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Alerts(ctx, "elsewhere", 0); err != nil || got != nil {
		t.Errorf("another workspace's alerts = %v, %v", got, err)
	}
	// A flood in one workspace does not push out the alerts of another.
	for range 5 {
		if err := s.SaveAlert(ctx, "loud", model.EnrichedAlert{RuleID: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		limit int
		want  string
	}{{2, "43"}, {0, "432"}, {100, "432"}} {
		got, err := s.Alerts(ctx, "w", tt.limit)
		if err != nil {
			t.Fatal(err)
		}
		var ids strings.Builder
		for _, a := range got {
			ids.WriteString(a.RuleID)
		}
		if ids.String() != tt.want {
			t.Errorf("Alerts(%d) = %s, want %s", tt.limit, ids.String(), tt.want)
		}
		if got[0].Event.CgroupID != 1<<63+1 || !got[0].Event.Timestamp.Equal(at) {
			t.Errorf("event = %+v", got[0].Event)
		}
	}
}

func TestFilesAreOwnerOnly(t *testing.T) {
	path := dbPath(t)
	s := open(t, path)
	save(t, s, "w", dockerScan("one"))
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if m := mode(t, p); m != 0o600 {
			t.Errorf("%s has mode %o", filepath.Base(p), m)
		}
	}
	s.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	open(t, path)
	if m := mode(t, path); m != 0o600 {
		t.Errorf("a widened database keeps mode %o", m)
	}
}

func TestRefusals(t *testing.T) {
	tests := []struct {
		name, want string
		make       func(t *testing.T, path string)
	}{
		{"newer schema", "newer", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE scans (x); PRAGMA user_version = 4")
		}},
		{"another program's database", "not a Kestrel database", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE users (x)")
		}},
		{"another program's database at the same version", "not a Kestrel database", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE users (x); PRAGMA user_version = 2")
		}},
		{"another program's database at this version", "not a Kestrel database", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE users (x); PRAGMA user_version = 3")
		}},
		{"another program's database at an older version", "not a Kestrel database", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE users (x); PRAGMA user_version = 1")
		}},
		{"not a database", "not a database", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(strings.Repeat("root:x:0:0\n", 200)), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := dbPath(t)
			tt.make(t, path)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if s, err := Open(path); err == nil {
				s.Close()
				t.Fatal("opened")
			} else if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v", err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) || mode(t, path) != 0o644 {
				t.Error("the refused file was changed")
			}
		})
	}
}

func TestSymlinkIsRefused(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "k.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(link); err == nil {
		s.Close()
		t.Fatal("opened through a symlink")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("the link target was created")
	}
}

func TestOddPathNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a b?mode=memory#%41.db")
	s := open(t, path)
	save(t, s, "w", dockerScan("one"))
	s.Close()
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		t.Fatalf("the database is not at the path given: %v", err)
	}
}

func TestReaderAndWritersOnSeparateHandles(t *testing.T) {
	path := dbPath(t)
	scan, watch := open(t, path), open(t, path)
	const rounds = 30
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 1; i <= rounds; i++ {
			one := dockerScan("one")
			one.Warnings = []string{fmt.Sprint(i)}
			for n := range i {
				one.Nodes = append(one.Nodes, model.Node{ID: fmt.Sprint(n)})
			}
			if err := scan.SaveScan(ctx, "w", one); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range rounds {
			scans, err := watch.LatestScans(ctx, "w")
			if err != nil {
				t.Error(err)
				return
			}
			if len(scans) > 0 && fmt.Sprint(len(scans[0].Nodes)) != scans[0].Warnings[0] {
				t.Errorf("scan %s read with %d nodes", scans[0].Warnings[0], len(scans[0].Nodes))
			}
			if err := watch.SaveAlert(ctx, "w", model.EnrichedAlert{}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	wg.Wait()
	if got, err := scan.Alerts(ctx, "w", 0); err != nil || len(got) != rounds {
		t.Errorf("%d alerts, %v", len(got), err)
	}
}

func TestOpeningANewDatabaseTwiceAtOnce(t *testing.T) {
	for range 20 {
		path := dbPath(t)
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := Open(path)
				if err != nil {
					t.Error(err)
					return
				}
				s.Close()
			}()
		}
		wg.Wait()
		if t.Failed() {
			return
		}
	}
}

// A scan from another process must not cut a running watch off from the
// database. Locks are per process, so this needs real processes.
func TestScanDuringWatch(t *testing.T) {
	const scanEnv, countEnv = "KESTREL_TEST_SCAN", "KESTREL_TEST_COUNT"
	if path := os.Getenv(scanEnv); path != "" {
		save(t, open(t, path), "w", dockerScan(fmt.Sprint(time.Now().UnixNano())))
		return
	}
	if path := os.Getenv(countEnv); path != "" {
		alerts, err := open(t, path).Alerts(ctx, "w", 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("alerts=%d\n", len(alerts))
		return
	}
	path := dbPath(t)
	run := func(env string) string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestScanDuringWatch$", "-test.v")
		cmd.Env = append(os.Environ(), env+"="+path)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	run(scanEnv)
	watch := open(t, path)
	for i := 1; i <= 3; i++ {
		if err := watch.SaveAlert(ctx, "w", model.EnrichedAlert{}); err != nil {
			t.Fatal(err)
		}
		if out := run(countEnv); !strings.Contains(out, fmt.Sprintf("alerts=%d\n", i)) {
			t.Fatalf("another process does not see alert %d: %s", i, out)
		}
		run(scanEnv)
		if scans := latest(t, watch, "w"); len(scans) != i+1 {
			t.Fatalf("the watching process sees %d scans, want %d", len(scans), i+1)
		}
	}
}

func TestAnotherUsersFilesAreRefused(t *testing.T) {
	path := dbPath(t)
	open(t, path).Close()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	me := os.Geteuid()
	if err := checkFile(path, info, me); err != nil {
		t.Errorf("our own file: %v", err)
	}
	// Seen by another user, the file is someone else's.
	if err := checkFile(path, info, me+1); err == nil {
		t.Error("another user's file was accepted")
	}
	// Root accepts it here because the directory has the same owner.
	if err := checkFile(path, info, 0); err != nil {
		t.Errorf("root, in the owner's directory: %v", err)
	}
}

func TestSideFileSymlinkIsRefused(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		path := dbPath(t)
		target := filepath.Join(filepath.Dir(path), "target")
		if err := os.Symlink(target, path+suffix); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(path); err == nil {
			s.Close()
			t.Errorf("opened with a symlink at %s", suffix)
		}
		if _, err := os.Lstat(target); err == nil {
			t.Errorf("the target of %s was created", suffix)
		}
	}
}
