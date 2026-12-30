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

func TestSnapshotRoundTrip(t *testing.T) {
	s := open(t, dbPath(t))
	if got, err := s.LatestSnapshot(ctx); got != nil || err != nil {
		t.Fatalf("empty store: %v, %v", got, err)
	}
	var h host
	p := exposedRoot("failed")
	p[model.PropPublishedPorts] = []string{"0.0.0.0:8081->80/tcp"}
	c := h.container("a", "web", p)
	h.cve(c, "CVE-1", "CRITICAL", "openssl")
	want := Build(h.nodes, h.edges, []string{"w"}, defaults(t), at)
	if err := s.SaveSnapshot(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.LatestSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.ID == 0 || got.Complete || !got.TakenAt.Equal(at) ||
		!reflect.DeepEqual(got.Warnings, want.Warnings) || !reflect.DeepEqual(got.Edges, want.Edges) ||
		!reflect.DeepEqual(got.Findings, want.Findings) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	for _, n := range got.Nodes {
		if n.ID != c {
			continue
		}
		if !model.Bool(n.Properties, model.PropExposed) || model.String(n.Properties, model.PropCVEScan) != "failed" ||
			!reflect.DeepEqual(model.Strings(n.Properties, model.PropPublishedPorts), []string{"0.0.0.0:8081->80/tcp"}) {
			t.Errorf("properties = %v", n.Properties)
		}
	}

	// A reloaded graph must be judged the same way as the one first built.
	again := Build(got.Nodes, got.Edges, []string{"w"}, defaults(t), at)
	if !reflect.DeepEqual(again.Findings, want.Findings) || again.Complete {
		t.Errorf("rebuilt findings = %+v, complete %v", again.Findings, again.Complete)
	}

	complete := &Snapshot{TakenAt: at, Complete: true}
	if err := s.SaveSnapshot(ctx, complete); err != nil {
		t.Fatal(err)
	}
	if got, err = s.LatestSnapshot(ctx); err != nil || !got.Complete || got.ID != complete.ID || got.Nodes != nil {
		t.Errorf("second snapshot = %+v, %v", got, err)
	}
}

func TestOldSnapshotsAreDropped(t *testing.T) {
	s := open(t, dbPath(t))
	node := []model.Node{{ID: "n"}}
	for range keepSnapshots + 3 {
		if err := s.SaveSnapshot(ctx, &Snapshot{TakenAt: at, Nodes: node}); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"snapshots", "nodes"} {
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != keepSnapshots {
			t.Errorf("%s holds %d rows, %v", table, n, err)
		}
	}
}

func TestAlerts(t *testing.T) {
	s := open(t, dbPath(t))
	s.maxAlerts = 3
	for i := range 5 {
		a := model.EnrichedAlert{RuleID: fmt.Sprint(i), Severity: "HIGH", BlastRadius: []string{"ROOT"},
			Event: model.RuntimeEvent{Timestamp: at, PID: 7, CgroupID: 1<<63 + 1}}
		if err := s.SaveAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		limit int
		want  string
	}{{2, "43"}, {0, "432"}, {100, "432"}} {
		got, err := s.Alerts(ctx, tt.limit)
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
	if err := s.SaveSnapshot(ctx, &Snapshot{TakenAt: at}); err != nil {
		t.Fatal(err)
	}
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
			raw(t, path, "CREATE TABLE snapshots (x); PRAGMA user_version = 2")
		}},
		{"another program's database", "not a Kestrel database", func(t *testing.T, path string) {
			raw(t, path, "CREATE TABLE users (x)")
		}},
		{"another program's database at the same version", "not a Kestrel database", func(t *testing.T, path string) {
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
	if err := s.SaveSnapshot(ctx, &Snapshot{TakenAt: at}); err != nil {
		t.Fatal(err)
	}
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
			snap := &Snapshot{TakenAt: at}
			for n := range i {
				snap.Nodes = append(snap.Nodes, model.Node{ID: fmt.Sprint(n)})
			}
			if err := scan.SaveSnapshot(ctx, snap); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range rounds {
			snap, err := watch.LatestSnapshot(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			if snap != nil && int64(len(snap.Nodes)) != snap.ID {
				t.Errorf("snapshot %d read with %d nodes", snap.ID, len(snap.Nodes))
			}
			if err := watch.SaveAlert(ctx, model.EnrichedAlert{}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	wg.Wait()
	if got, err := scan.Alerts(ctx, 0); err != nil || len(got) != rounds {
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
		if err := open(t, path).SaveSnapshot(ctx, &Snapshot{TakenAt: at}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if path := os.Getenv(countEnv); path != "" {
		alerts, err := open(t, path).Alerts(ctx, 0)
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
		if err := watch.SaveAlert(ctx, model.EnrichedAlert{}); err != nil {
			t.Fatal(err)
		}
		if out := run(countEnv); !strings.Contains(out, fmt.Sprintf("alerts=%d\n", i)) {
			t.Fatalf("another process does not see alert %d: %s", i, out)
		}
		run(scanEnv)
		snap, err := watch.LatestSnapshot(ctx)
		if err != nil || snap.ID != int64(i+1) {
			t.Fatalf("the watching process sees snapshot %+v, want %d (%v)", snap, i+1, err)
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
