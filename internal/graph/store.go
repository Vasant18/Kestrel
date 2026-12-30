package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	schemaVersion   = 2
	keepScans       = 5  // of each source
	keepEvaluations = 20 // of each workspace
	maxAlerts       = 100_000

	// DefaultWorkspace is used when none is named.
	DefaultWorkspace = "default"
)

const schema = `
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
`

// tables is how many the schema has.
const tables = 11

// Store keeps scans, evaluations and alerts in SQLite. Several processes may use one
// database at once.
type Store struct {
	db        *sql.DB
	maxAlerts int64
	// Held until the database is closed. Closing any descriptor of a file drops
	// every lock this process has on it, SQLite's included. For the same reason
	// a process must hold one Store per database.
	files []*os.File
}

// Open opens or creates the database, readable by its owner only. It refuses a
// database written by a newer version and a file that is not a Kestrel database.
func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	// SQLite would write through to whatever is already there.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := checkSideFile(abs + suffix); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	// Create the file first so that SQLite cannot create it with a wider mode.
	f, err := openRegular(abs, os.O_CREATE)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}

	// A URL, so that '?', '#' and '%' in the path stay part of the path.
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: url.Values{
		"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"},
		"_txlock": {"immediate"},
	}.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	s := &Store{db: db, maxAlerts: maxAlerts, files: []*os.File{f}}
	// Switching a new database to WAL can report "busy" at once, without using
	// the busy timeout, while another process is opening it.
	deadline := time.Now().Add(5 * time.Second)
	for wait := time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		err = s.setUp(context.Background(), abs)
		if !busy(err) || time.Now().After(deadline) {
			break
		}
		time.Sleep(wait)
	}
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	return s, nil
}

func busy(err error) bool {
	var e *sqlite.Error
	// The low byte is the primary result code.
	return errors.As(err, &e) && e.Code()&0xff == sqlite3.SQLITE_BUSY
}

// openRegular never follows a symlink: watch runs as root, often in a directory
// other users can write to.
func openRegular(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|flag, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = checkFile(path, info, os.Geteuid())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func checkSideFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return checkFile(path, info, os.Geteuid())
}

// checkFile refuses what another user could have left to be filled with
// findings. A file must be ours or, for root, belong to whoever owns its
// directory, so that sudo works on a user's own database.
func checkFile(path string, info fs.FileInfo, uid int) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	owner, ok := ownerOf(info)
	if ok && owner == uid {
		return nil
	}
	if ok && uid == 0 {
		dir, err := os.Stat(filepath.Dir(path))
		if err != nil {
			return err
		}
		if dirOwner, ok := ownerOf(dir); ok && dirOwner == owner {
			return nil
		}
	}
	return fmt.Errorf("%s belongs to another user", path)
}

func ownerOf(info fs.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func restrict(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	// A failure matters only if others can still read the file.
	if err := f.Chmod(0o600); err != nil && info.Mode().Perm()&0o077 != 0 {
		return err
	}
	return nil
}

// restrictAll narrows the database and any side file that is wider than it
// should be.
func (s *Store) restrictAll(path string) error {
	if err := restrict(s.files[0]); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode().Perm()&0o077 == 0 {
			continue
		}
		f, err := openRegular(path+suffix, 0)
		if err != nil {
			return err
		}
		s.files = append(s.files, f)
		if err := restrict(f); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) setUp(ctx context.Context, path string) error {
	// The transaction takes the write lock at once, so two processes cannot both
	// create the tables.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version, found, ours, old int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > schemaVersion {
		return fmt.Errorf("the database has schema version %d, newer than the %d this build knows", version, schemaVersion)
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*),
			count(*) FILTER (WHERE name IN ('scans','nodes','edges','evaluations','findings','first_seen','alerts','cursors','users','sessions','tokens')),
			count(*) FILTER (WHERE name IN ('snapshots','nodes','edges','findings','alerts'))
		FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&found, &ours, &old)
	if err != nil {
		return err
	}
	switch {
	case version == schemaVersion && ours == tables:
	case version == 0 && found == 0:
		if err := createTables(ctx, tx); err != nil {
			return err
		}
	case version == 1 && old == 5:
		if err := upgrade(ctx, tx); err != nil {
			return fmt.Errorf("upgrading the database: %w", err)
		}
	default:
		return errors.New("not a Kestrel database")
	}
	// Permissions change only now, so that pointing at the wrong file does not
	// alter it. SQLite gives new -wal and -shm files the database's mode.
	if err := s.restrictAll(path); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "PRAGMA journal_mode = WAL")
	return err
}

func (s *Store) Close() error {
	err := s.db.Close()
	for _, f := range s.files {
		f.Close()
	}
	s.files = nil
	return err
}

func createTables(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, schema+fmt.Sprintf("PRAGMA user_version = %d;", schemaVersion))
	return err
}

// write runs f in one transaction, which takes the write lock at once.
func (s *Store) write(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// read runs f in one read-only transaction, so it neither takes the write lock
// nor sees half of a write.
func (s *Store) read(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return f(tx)
}

// SaveScan writes a scan and drops all but the newest ones of its source.
func (s *Store) SaveScan(ctx context.Context, workspace string, scan *model.Scan) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if scan.Source.Kind == model.SourceDocker {
			// The first scan after an upgrade takes the place of what was there.
			if _, err := tx.ExecContext(ctx, "DELETE FROM scans WHERE workspace = ? AND source = ?", workspace, upgradedSource.Key()); err != nil {
				return err
			}
		}
		return saveScan(ctx, tx, workspace, scan)
	})
	if err != nil {
		return fmt.Errorf("store: saving the scan: %w", err)
	}
	return nil
}

func saveScan(ctx context.Context, tx *sql.Tx, workspace string, scan *model.Scan) error {
	warnings, err := json.Marshal(scan.Warnings)
	if err != nil {
		return err
	}
	key := scan.Source.Key()
	res, err := tx.ExecContext(ctx, "INSERT INTO scans (workspace, source, label, taken_at, complete, warnings) VALUES (?, ?, ?, ?, ?, ?)",
		workspace, key, scan.Source.Label, scan.TakenAt.UTC().Format(time.RFC3339Nano), scan.Complete, string(warnings))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if err := insertRows(ctx, tx, "INSERT INTO nodes VALUES (?, ?, ?)", id, scan.Nodes); err != nil {
		return err
	}
	if err := insertRows(ctx, tx, "INSERT INTO edges VALUES (?, ?, ?)", id, scan.Edges); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM scans WHERE workspace = ? AND source = ? AND id NOT IN
		(SELECT id FROM scans WHERE workspace = ? AND source = ? ORDER BY id DESC LIMIT ?)`, workspace, key, workspace, key, keepScans)
	return err
}

func insertRows[T any](ctx context.Context, tx *sql.Tx, query string, parent int64, rows []T) error {
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i, row := range rows {
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, parent, i, string(data)); err != nil {
			return err
		}
	}
	return nil
}

// LatestScans returns the newest scan of every source of a workspace, sorted by
// source.
func (s *Store) LatestScans(ctx context.Context, workspace string) ([]model.Scan, error) {
	var out []model.Scan
	err := s.read(ctx, func(tx *sql.Tx) error {
		ids, err := scanHeads(ctx, tx, workspace, &out)
		if err != nil {
			return err
		}
		for i, id := range ids {
			if out[i].Nodes, err = readRows[model.Node](ctx, tx, "SELECT data FROM nodes WHERE scan_id = ? ORDER BY seq", id); err != nil {
				return err
			}
			if out[i].Edges, err = readRows[model.Edge](ctx, tx, "SELECT data FROM edges WHERE scan_id = ? ORDER BY seq", id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading the scans: %w", err)
	}
	return out, nil
}

func scanHeads(ctx context.Context, tx *sql.Tx, workspace string, out *[]model.Scan) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, source, label, taken_at, complete, warnings FROM scans
		WHERE id IN (SELECT max(id) FROM scans WHERE workspace = ? GROUP BY source) ORDER BY source`, workspace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var scan model.Scan
		var key, label, at, warnings string
		if err := rows.Scan(&id, &key, &label, &at, &scan.Complete, &warnings); err != nil {
			return nil, err
		}
		source, ok := model.ParseSourceKey(key)
		if !ok {
			return nil, fmt.Errorf("scan %d has the source %q", id, model.Short(key, 100))
		}
		scan.Source = source
		scan.Source.Label = label
		if scan.TakenAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(warnings), &scan.Warnings); err != nil {
			return nil, err
		}
		ids = append(ids, id)
		*out = append(*out, scan)
	}
	return ids, rows.Err()
}

// ForgetSource drops the scans of a source that is gone. It reports whether there
// were any.
func (s *Store) ForgetSource(ctx context.Context, workspace, key string) (bool, error) {
	var n int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM scans WHERE workspace = ? AND source = ?", workspace, key)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: forgetting the source: %w", err)
	}
	return n > 0, nil
}

// SaveEvaluation writes an evaluation. It sets when each finding was first seen,
// and Resolved to what the evaluation before it found and this one did not.
func (s *Store) SaveEvaluation(ctx context.Context, workspace string, e *Evaluation) error {
	err := s.write(ctx, func(tx *sql.Tx) error { return saveEvaluation(ctx, tx, workspace, e) })
	if err != nil {
		return fmt.Errorf("store: saving the evaluation: %w", err)
	}
	return nil
}

func saveEvaluation(ctx context.Context, tx *sql.Tx, workspace string, e *Evaluation) error {
	before, err := latestEvaluation(ctx, tx, workspace)
	if err != nil {
		return err
	}
	now := map[string]bool{}
	for i := range e.Findings {
		f := &e.Findings[i]
		now[f.ID] = true
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO first_seen VALUES (?, ?, ?)", workspace, f.ID, e.TakenAt.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		var at string
		if err := tx.QueryRowContext(ctx, "SELECT seen_at FROM first_seen WHERE workspace = ? AND finding = ?", workspace, f.ID).Scan(&at); err != nil {
			return err
		}
		if f.FirstSeen, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	e.Resolved = nil
	if before != nil {
		for _, f := range before.Findings {
			if !now[f.ID] {
				e.Resolved = append(e.Resolved, f)
				if _, err := tx.ExecContext(ctx, "DELETE FROM first_seen WHERE workspace = ? AND finding = ?", workspace, f.ID); err != nil {
					return err
				}
			}
		}
	}
	head := *e
	head.Findings = nil // in rows of their own
	data, err := json.Marshal(head)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO evaluations (workspace, data) VALUES (?, ?)", workspace, string(data))
	if err != nil {
		return err
	}
	if e.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	if err := insertRows(ctx, tx, "INSERT INTO findings VALUES (?, ?, ?)", e.ID, e.Findings); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM evaluations WHERE workspace = ? AND id NOT IN
		(SELECT id FROM evaluations WHERE workspace = ? ORDER BY id DESC LIMIT ?)`, workspace, workspace, keepEvaluations)
	return err
}

// LatestEvaluation returns the newest evaluation, or nil and no error when there
// is none.
func (s *Store) LatestEvaluation(ctx context.Context, workspace string) (*Evaluation, error) {
	var e *Evaluation
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		e, err = latestEvaluation(ctx, tx, workspace)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading the evaluation: %w", err)
	}
	return e, nil
}

func latestEvaluation(ctx context.Context, tx *sql.Tx, workspace string) (*Evaluation, error) {
	var e Evaluation
	var id int64
	var data []byte
	err := tx.QueryRowContext(ctx, "SELECT id, data FROM evaluations WHERE workspace = ? ORDER BY id DESC LIMIT 1", workspace).Scan(&id, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, err
	}
	e.ID = id
	e.Findings, err = readRows[model.Finding](ctx, tx, "SELECT data FROM findings WHERE evaluation_id = ? ORDER BY seq", id)
	return &e, err
}

// Workspaces lists the workspaces that hold a scan, an evaluation or an alert.
func (s *Store) Workspaces(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT workspace FROM scans UNION SELECT workspace FROM evaluations
		UNION SELECT workspace FROM alerts ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("store: reading the workspaces: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var w string
		if err := rows.Scan(&w); err != nil {
			return nil, fmt.Errorf("store: reading the workspaces: %w", err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Cursor returns how far a log of a source has been read, or "".
func (s *Store) Cursor(ctx context.Context, workspace, source, name string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM cursors WHERE workspace = ? AND source = ? AND name = ?", workspace, source, name).Scan(&value)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store: reading a cursor: %w", err)
	}
	return value, nil
}

func (s *Store) SetCursor(ctx context.Context, workspace, source, name, value string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO cursors VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET value = excluded.value", workspace, source, name, value)
	if err != nil {
		return fmt.Errorf("store: saving a cursor: %w", err)
	}
	return nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func readRows[T any](ctx context.Context, q querier, query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var v T
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SaveAlert records an alert. Past the retention limit the oldest are dropped.
func (s *Store) SaveAlert(ctx context.Context, workspace string, a model.EnrichedAlert) error {
	if err := s.saveAlert(ctx, workspace, a); err != nil {
		return fmt.Errorf("store: saving the alert: %w", err)
	}
	return nil
}

func (s *Store) saveAlert(ctx context.Context, workspace string, a model.EnrichedAlert) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "INSERT INTO alerts (workspace, data) VALUES (?, ?)", workspace, string(data))
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM alerts WHERE id <= ?", id-s.maxAlerts)
		return err
	})
}

// Alerts returns up to limit alerts, newest first. A limit of 0 or less returns
// all that are kept.
func (s *Store) Alerts(ctx context.Context, workspace string, limit int) ([]model.EnrichedAlert, error) {
	if limit <= 0 {
		limit = -1
	}
	out, err := readRows[model.EnrichedAlert](ctx, s.db, "SELECT data FROM alerts WHERE workspace = ? ORDER BY id DESC LIMIT ?", workspace, limit)
	if err != nil {
		return nil, fmt.Errorf("store: reading alerts: %w", err)
	}
	return out, nil
}
