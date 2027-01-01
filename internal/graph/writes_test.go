package graph

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Saving a large scan holds the write lock for longer than SQLite waits for it.
// What else has to be written waits its turn and is not lost.
func TestAWriteWaitsForALongOne(t *testing.T) {
	t.Parallel()
	s := open(t, dbPath(t))
	started, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- s.write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO cursors VALUES ('w', 's', 'n', 'v')"); err != nil {
				return err
			}
			close(started)
			time.Sleep(6 * time.Second)
			return nil
		})
	}()
	<-started
	begin := time.Now()
	if err := s.TouchToken(ctx, "none", begin); err != nil || time.Since(begin) > time.Second {
		t.Errorf("recording the use of a token waited %s: %v", time.Since(begin), err)
	}
	if err := s.SaveAlert(ctx, "w", model.EnrichedAlert{RuleID: "R"}); err != nil {
		t.Error("an alert during a long write:", err)
	}
	if err := s.SetCursor(ctx, "w", "s", "other", "v"); err != nil {
		t.Error("a cursor during a long write:", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Another process, the command line beside a running hub, holds the lock.
func TestAWriteWaitsForAnotherProcess(t *testing.T) {
	t.Parallel()
	path := dbPath(t)
	s := open(t, path)
	other, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(6*time.Second, func() { _ = tx.Rollback() })
	if err := s.SaveAlert(ctx, "w", model.EnrichedAlert{RuleID: "R"}); err != nil {
		t.Error("an alert while another process writes:", err)
	}
}

// The alerts of one workspace share its room. A source that floods loses its own.
func TestAFloodDropsItsOwnAlerts(t *testing.T) {
	s := open(t, dbPath(t))
	s.maxAlerts = 100
	add := func(source string, i int) {
		t.Helper()
		if err := s.SaveAlert(ctx, "w", model.EnrichedAlert{RuleID: fmt.Sprint(i), Source: source}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 10 {
		add("docker:quiet", i)
	}
	for i := range 500 {
		add("docker:loud", i)
	}
	all, err := s.Alerts(ctx, "w", 0)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, a := range all {
		count[a.Source]++
	}
	// Trimming is not done on every insert, so there may be a few more.
	if count["docker:quiet"] != 10 || count["docker:loud"] < 85 || len(all) > 102 {
		t.Errorf("kept %v", count)
	}
	// Two loud ones end up with half each of what the quiet one leaves.
	for i := range 500 {
		add("docker:louder", i)
	}
	all, _ = s.Alerts(ctx, "w", 0)
	count = map[string]int{}
	for _, a := range all {
		count[a.Source]++
	}
	if count["docker:quiet"] != 10 || count["docker:loud"] < 40 || count["docker:louder"] < 40 || len(all) > 102 {
		t.Errorf("kept %v", count)
	}
}
