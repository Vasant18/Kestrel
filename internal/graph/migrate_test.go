package graph

import (
	"database/sql"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// versionTwo is the schema that released databases of the second version have.
const versionTwo = `
CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, source TEXT NOT NULL, label TEXT NOT NULL, taken_at TEXT NOT NULL, complete INTEGER NOT NULL, warnings TEXT NOT NULL);
CREATE INDEX scans_by_source ON scans (workspace, source, id);
CREATE TABLE nodes (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (scan_id, seq));
CREATE TABLE edges (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (scan_id, seq));
CREATE TABLE evaluations (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX evaluations_by_workspace ON evaluations (workspace, id);
CREATE TABLE findings (evaluation_id INTEGER NOT NULL REFERENCES evaluations(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (evaluation_id, seq));
CREATE TABLE first_seen (workspace TEXT NOT NULL, finding TEXT NOT NULL, seen_at TEXT NOT NULL, PRIMARY KEY (workspace, finding));
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX alerts_by_workspace ON alerts (workspace, id);
CREATE TABLE cursors (workspace TEXT NOT NULL, source TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (workspace, source, name));
CREATE TABLE users (name TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE sessions (hash TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE, expires_at TEXT NOT NULL);
CREATE TABLE tokens (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, workspace TEXT NOT NULL, source TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT NOT NULL);
INSERT INTO scans VALUES (1, 'default', 'aws:1', 'half a second later', '2026-03-01T12:00:00.5Z', 1, 'null');
INSERT INTO scans VALUES (2, 'default', 'aws:1', 'on the second', '2026-03-01T12:00:00Z', 1, 'null');
INSERT INTO nodes VALUES (1, 0, '{"id":"bucket:aws:b","type":"BUCKET","label":"b"}');
INSERT INTO alerts VALUES (7, 'default', '{"rule_id":"R","source":"docker:h"}'), (8, 'default', '{"rule_id":"S"}');
INSERT INTO cursors VALUES ('default', 'aws:1', 'events', 'here');
INSERT INTO users VALUES ('ann', 'hash', 'admin', '2026-03-01T00:00:00Z');
PRAGMA user_version = 2;`

func TestUpgradeFromVersionTwo(t *testing.T) {
	path := dbPath(t)
	raw(t, path, versionTwo)
	for range 2 { // the second time there is nothing left to change
		s := open(t, path)
		scans := latest(t, s, DefaultWorkspace)
		if len(scans) != 1 || scans[0].Source.Label != "half a second later" || len(scans[0].Nodes) != 1 {
			t.Errorf("scans = %+v", scans)
		}
		alerts, err := s.Alerts(ctx, DefaultWorkspace, 0)
		if err != nil || len(alerts) != 2 || alerts[0].RuleID != "S" {
			t.Errorf("alerts = %+v, %v", alerts, err)
		}
		if got, err := s.Cursor(ctx, DefaultWorkspace, "aws:1", "events"); err != nil || got != "here" {
			t.Errorf("cursor = %q, %v", got, err)
		}
		if u, err := s.UserByName(ctx, "ann"); err != nil || u == nil {
			t.Errorf("user = %v, %v", u, err)
		}
		if err := s.SaveAlert(ctx, DefaultWorkspace, model.EnrichedAlert{RuleID: "T", Source: "docker:h"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM alerts WHERE id > 8"); err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 3 {
		t.Errorf("version %d, %v", version, err)
	}
	var source string
	if err := db.QueryRow("SELECT source FROM alerts WHERE id = 7").Scan(&source); err != nil || source != "docker:h" {
		t.Errorf("the source of an old alert = %q, %v", source, err)
	}
}
