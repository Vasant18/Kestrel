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
	schemaVersion = 1
	keepSnapshots = 20
	maxAlerts     = 100_000
)

const schema = `
CREATE TABLE snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, taken_at TEXT NOT NULL, complete INTEGER NOT NULL, warnings TEXT NOT NULL);
CREATE TABLE nodes (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE edges (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE findings (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (snapshot_id, seq));
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
`

// Snapshot is the result of one scan.
type Snapshot struct {
	ID       int64
	TakenAt  time.Time
	Complete bool
	Warnings []string
	Nodes    []model.Node
	Edges    []model.Edge
	Findings []model.Finding
}

// Store keeps snapshots and alerts in SQLite. Several processes may use one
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
	var version, tables, ours int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > schemaVersion {
		return fmt.Errorf("the database has schema version %d, newer than the %d this build knows", version, schemaVersion)
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE name IN ('snapshots','nodes','edges','findings','alerts'))
		FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables, &ours)
	if err != nil {
		return err
	}
	switch {
	case version == schemaVersion && ours == 5:
	case version == 0 && tables == 0:
		if _, err := tx.ExecContext(ctx, schema+fmt.Sprintf("PRAGMA user_version = %d;", schemaVersion)); err != nil {
			return err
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

// SaveSnapshot writes a snapshot, sets its ID and drops all but the newest ones.
func (s *Store) SaveSnapshot(ctx context.Context, snap *Snapshot) error {
	id, err := s.saveSnapshot(ctx, snap)
	if err != nil {
		return fmt.Errorf("store: saving the snapshot: %w", err)
	}
	snap.ID = id
	return nil
}

func (s *Store) saveSnapshot(ctx context.Context, snap *Snapshot) (int64, error) {
	warnings, err := json.Marshal(snap.Warnings)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT INTO snapshots (taken_at, complete, warnings) VALUES (?, ?, ?)",
		snap.TakenAt.UTC().Format(time.RFC3339Nano), snap.Complete, string(warnings))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := insertRows(ctx, tx, "INSERT INTO nodes VALUES (?, ?, ?)", id, snap.Nodes); err != nil {
		return 0, err
	}
	if err := insertRows(ctx, tx, "INSERT INTO edges VALUES (?, ?, ?)", id, snap.Edges); err != nil {
		return 0, err
	}
	if err := insertRows(ctx, tx, "INSERT INTO findings VALUES (?, ?, ?)", id, snap.Findings); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)", keepSnapshots)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func insertRows[T any](ctx context.Context, tx *sql.Tx, query string, snapshot int64, rows []T) error {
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
		if _, err := stmt.ExecContext(ctx, snapshot, i, string(data)); err != nil {
			return err
		}
	}
	return nil
}

// LatestSnapshot returns the newest snapshot, or nil and no error when there is
// none.
func (s *Store) LatestSnapshot(ctx context.Context) (*Snapshot, error) {
	snap, err := s.latestSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: reading the snapshot: %w", err)
	}
	return snap, nil
}

func (s *Store) latestSnapshot(ctx context.Context) (*Snapshot, error) {
	// Read-only, so it neither takes the write lock nor sees half a snapshot.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var snap Snapshot
	var at, warnings string
	err = tx.QueryRowContext(ctx, "SELECT id, taken_at, complete, warnings FROM snapshots ORDER BY id DESC LIMIT 1").
		Scan(&snap.ID, &at, &snap.Complete, &warnings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if snap.TakenAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(warnings), &snap.Warnings); err != nil {
		return nil, err
	}
	if snap.Nodes, err = readRows[model.Node](ctx, tx, "SELECT data FROM nodes WHERE snapshot_id = ? ORDER BY seq", snap.ID); err != nil {
		return nil, err
	}
	if snap.Edges, err = readRows[model.Edge](ctx, tx, "SELECT data FROM edges WHERE snapshot_id = ? ORDER BY seq", snap.ID); err != nil {
		return nil, err
	}
	if snap.Findings, err = readRows[model.Finding](ctx, tx, "SELECT data FROM findings WHERE snapshot_id = ? ORDER BY seq", snap.ID); err != nil {
		return nil, err
	}
	return &snap, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func readRows[T any](ctx context.Context, q querier, query string, arg any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, arg)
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
func (s *Store) SaveAlert(ctx context.Context, a model.EnrichedAlert) error {
	if err := s.saveAlert(ctx, a); err != nil {
		return fmt.Errorf("store: saving the alert: %w", err)
	}
	return nil
}

func (s *Store) saveAlert(ctx context.Context, a model.EnrichedAlert) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT INTO alerts (data) VALUES (?)", string(data))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM alerts WHERE id <= ?", id-s.maxAlerts); err != nil {
		return err
	}
	return tx.Commit()
}

// Alerts returns up to limit alerts, newest first. A limit of 0 or less returns
// all that are kept.
func (s *Store) Alerts(ctx context.Context, limit int) ([]model.EnrichedAlert, error) {
	if limit <= 0 {
		limit = -1
	}
	out, err := readRows[model.EnrichedAlert](ctx, s.db, "SELECT data FROM alerts ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("store: reading alerts: %w", err)
	}
	return out, nil
}
