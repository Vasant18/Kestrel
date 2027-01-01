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
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	schemaVersion   = 3
	keepScans       = 5       // of each source
	keepEvaluations = 20      // of each workspace
	maxAlerts       = 100_000 // of each workspace

	// DefaultWorkspace is used when none is named.
	DefaultWorkspace = "default"

	// The times of scans are ordered by the database as text, which needs every
	// one of them to be written with the same number of digits.
	scanTime = "2006-01-02T15:04:05.000000000Z07:00"
	// A scan dated further ahead of the clock than this was taken when the clock
	// was wrong, and is not the newest of its source while there is another.
	clockAhead = 5 * time.Minute
	// How long a write waits for another process to finish writing.
	writeWait = 2 * time.Minute
)

// ErrOlder is returned by SaveNewerScan.
var ErrOlder = errors.New("there is a newer scan of this source already")

const schema = `
CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, source TEXT NOT NULL, label TEXT NOT NULL, taken_at TEXT NOT NULL, complete INTEGER NOT NULL, warnings TEXT NOT NULL);
CREATE INDEX scans_by_source ON scans (workspace, source, id);
CREATE TABLE nodes (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (scan_id, seq));
CREATE TABLE edges (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (scan_id, seq));
CREATE TABLE evaluations (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX evaluations_by_workspace ON evaluations (workspace, id);
CREATE TABLE findings (evaluation_id INTEGER NOT NULL REFERENCES evaluations(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (evaluation_id, seq));
CREATE TABLE first_seen (workspace TEXT NOT NULL, finding TEXT NOT NULL, seen_at TEXT NOT NULL, PRIMARY KEY (workspace, finding));
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, data TEXT NOT NULL, source TEXT NOT NULL DEFAULT '');
CREATE INDEX alerts_by_workspace ON alerts (workspace, id);
CREATE INDEX alerts_by_source ON alerts (workspace, source, id);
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
	mu        sync.Mutex
	written   map[string]int64 // alerts by workspace since the store was opened
	// writing lets one write of this process at the database at a time, so that
	// they wait for each other as long as it takes and not as long as SQLite
	// waits for a lock.
	writing chan struct{}
	dir     string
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
	s := &Store{db: db, maxAlerts: maxAlerts, written: map[string]int64{}, files: []*os.File{f},
		writing: make(chan struct{}, 1), dir: filepath.Dir(abs)}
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
	case version == 2 && ours == tables:
		if err := fromTwo(ctx, tx); err != nil {
			return fmt.Errorf("upgrading the database: %w", err)
		}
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

// write runs f in one transaction, which takes the write lock at once. It waits
// its turn behind the other writes of this process, and tries again while
// another process holds the lock, so f may be run more than once.
func (s *Store) write(ctx context.Context, f func(tx *sql.Tx) error) error {
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	case <-ctx.Done():
		return ctx.Err()
	}
	deadline := time.Now().Add(writeWait)
	for wait := 10 * time.Millisecond; ; wait = min(2*wait, time.Second) {
		err := s.transaction(ctx, f)
		if !busy(err) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return err
		}
	}
}

func (s *Store) transaction(ctx context.Context, f func(tx *sql.Tx) error) error {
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

// Dir is the directory the database is in.
func (s *Store) Dir() string { return s.dir }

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

// SaveScan writes a scan and drops all but the newest ones of its source. The
// newest is the one taken last, so a scan that arrives late does not take the
// place of a later one.
func (s *Store) SaveScan(ctx context.Context, workspace string, scan *model.Scan) error {
	return s.putScan(ctx, workspace, scan, false)
}

// SaveNewerScan is SaveScan that refuses, with ErrOlder, a scan taken before one
// of the same source that is stored.
func (s *Store) SaveNewerScan(ctx context.Context, workspace string, scan *model.Scan) error {
	return s.putScan(ctx, workspace, scan, true)
}

func (s *Store) putScan(ctx context.Context, workspace string, scan *model.Scan, onlyNewer bool) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if onlyNewer {
			var later int
			err := tx.QueryRowContext(ctx, "SELECT count(*) FROM scans WHERE workspace = ? AND source = ? AND taken_at > ? AND taken_at <= ?",
				workspace, scan.Source.Key(), scan.TakenAt.UTC().Format(scanTime), ahead()).Scan(&later)
			if err != nil {
				return err
			}
			if later > 0 {
				return ErrOlder
			}
		}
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

// ahead is the latest time a scan can have been taken at, as it is stored.
func ahead() string { return time.Now().Add(clockAhead).UTC().Format(scanTime) }

func saveScan(ctx context.Context, tx *sql.Tx, workspace string, scan *model.Scan) error {
	warnings, err := json.Marshal(scan.Warnings)
	if err != nil {
		return err
	}
	key := scan.Source.Key()
	res, err := tx.ExecContext(ctx, "INSERT INTO scans (workspace, source, label, taken_at, complete, warnings) VALUES (?, ?, ?, ?, ?, ?)",
		workspace, key, scan.Source.Label, scan.TakenAt.UTC().Format(scanTime), scan.Complete, string(warnings))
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
		(SELECT id FROM scans WHERE workspace = ? AND source = ? ORDER BY taken_at > ?, taken_at DESC, id DESC LIMIT ?)`,
		workspace, key, workspace, key, ahead(), keepScans)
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
	rows, err := tx.QueryContext(ctx, `SELECT id, source, label, taken_at, complete, warnings FROM
		(SELECT *, row_number() OVER (PARTITION BY source ORDER BY taken_at > ?, taken_at DESC, id DESC) AS place
			FROM scans WHERE workspace = ?)
		WHERE place = 1 ORDER BY source`, ahead(), workspace)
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

// ForgetSource drops the scans of a source that is gone, and what a hub noted
// about its pushes. It reports whether there was anything of it.
func (s *Store) ForgetSource(ctx context.Context, workspace, key string) (bool, error) {
	var n int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		n = 0
		for _, q := range []string{
			"DELETE FROM scans WHERE workspace = ? AND source = ?",
			"DELETE FROM cursors WHERE workspace = ? AND source = ? AND name LIKE '" + pushMark + "%'",
		} {
			res, err := tx.ExecContext(ctx, q, workspace, key)
			if err != nil {
				return err
			}
			changed, err := res.RowsAffected()
			if err != nil {
				return err
			}
			n += changed
		}
		if n == 0 {
			return nil
		}
		// What could not be judged may be judged without this source.
		_, err := tx.ExecContext(ctx, "DELETE FROM cursors WHERE workspace = ? AND source = '' AND name = ?", workspace, judgingMark)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: forgetting the source: %w", err)
	}
	return n > 0, nil
}

// A hub keeps two marks among the cursors, under names no audit log uses: that
// it has begun to judge a workspace, and that a push of a source did not get
// through.
const (
	judgingMark = "hub.judging"
	pushMark    = "hub.push."
)

// PushFailure is the last push of one kind from a source that did not get
// through.
type PushFailure struct {
	Source string    `json:"-"`
	Kind   string    `json:"-"` // PushScan or PushAlerts
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// Kinds of push.
const (
	PushScan   = "scan"
	PushAlerts = "alerts"
)

// SetPushFailure replaces what was noted for the source and kind, so there is
// never more than one for each.
func (s *Store) SetPushFailure(ctx context.Context, workspace string, f PushFailure) error {
	value, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.SetCursor(ctx, workspace, f.Source, pushMark+f.Kind, string(value))
}

// ClearPushFailure is for a push that got through.
func (s *Store) ClearPushFailure(ctx context.Context, workspace, source, kind string) error {
	_, err := s.changed(ctx, "DELETE FROM cursors WHERE workspace = ? AND source = ? AND name = ?", workspace, source, pushMark+kind)
	if err != nil {
		return fmt.Errorf("store: clearing a failed push: %w", err)
	}
	return nil
}

// PushFailures lists what did not get through in a workspace, by source.
func (s *Store) PushFailures(ctx context.Context, workspace string) ([]PushFailure, error) {
	var out []PushFailure
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT source, name, value FROM cursors WHERE workspace = ? AND name IN (?, ?) ORDER BY source, name",
			workspace, pushMark+PushScan, pushMark+PushAlerts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f PushFailure
			var name, value string
			if err := rows.Scan(&f.Source, &name, &value); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(value), &f); err != nil {
				return err
			}
			f.Kind = strings.TrimPrefix(name, pushMark)
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading the failed pushes: %w", err)
	}
	return out, nil
}

// SetJudging notes that a workspace is being judged, or that this has ended.
func (s *Store) SetJudging(ctx context.Context, workspace string, judging bool) error {
	if judging {
		return s.SetCursor(ctx, workspace, "", judgingMark, time.Now().UTC().Format(time.RFC3339))
	}
	_, err := s.changed(ctx, "DELETE FROM cursors WHERE workspace = ? AND source = '' AND name = ?", workspace, judgingMark)
	if err != nil {
		return fmt.Errorf("store: noting the end of an evaluation: %w", err)
	}
	return nil
}

// Judging lists the workspaces whose judging began and was not seen to end.
func (s *Store) Judging(ctx context.Context) ([]string, error) {
	var out []string
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT workspace FROM cursors WHERE source = '' AND name = ? ORDER BY workspace", judgingMark)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w string
			if err := rows.Scan(&w); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: reading what was being judged: %w", err)
	}
	return out, nil
}

// WithAge brings the warnings of an evaluation up to the time they are read: a
// source that was not scanned for too long is said to be so, once, with the age
// it has now. old reports whether there is such a source.
func WithAge(warnings []string, sources []SourceState, now time.Time) (out []string, old bool) {
	out = warnings
	var added []string
	for _, s := range sources {
		age := now.Sub(s.TakenAt)
		if age <= staleAfter {
			continue
		}
		old = true
		// The sentence of an evaluation, which may have found it old already.
		start := sourceName(s.Source) + " was last scanned "
		out = slices.DeleteFunc(slices.Clone(out), func(w string) bool {
			return strings.HasPrefix(w, start) && strings.HasSuffix(w, " days ago")
		})
		added = append(added, fmt.Sprintf("%s%d days ago", start, int(age.Hours()/24)))
	}
	if !old {
		return warnings, false
	}
	return append(added, out...), true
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
	_, err := s.changed(ctx, "INSERT INTO cursors VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET value = excluded.value", workspace, source, name, value)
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

// SaveAlert records an alert. Past the retention limit of its workspace alerts
// are dropped, up to one in a hundred later than that: the oldest of the sources
// that have more than their share, so that one source that floods loses its own
// and not those of others.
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
	s.mu.Lock()
	// Counting the alerts reads an index over all that are kept.
	trim := s.written[workspace]%(s.maxAlerts/100+1) == 0
	s.written[workspace]++
	s.mu.Unlock()
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO alerts (workspace, data, source) VALUES (?, ?, ?)", workspace, string(data), a.Source); err != nil || !trim {
			return err
		}
		return trimAlerts(ctx, tx, workspace, s.maxAlerts)
	})
}

func trimAlerts(ctx context.Context, tx *sql.Tx, workspace string, most int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT source, count(*) FROM alerts WHERE workspace = ? GROUP BY source ORDER BY count(*), source", workspace)
	if err != nil {
		return err
	}
	defer rows.Close()
	type kept struct {
		source string
		count  int64
	}
	var all []kept
	var total int64
	for rows.Next() {
		var k kept
		if err := rows.Scan(&k.source, &k.count); err != nil {
			return err
		}
		all = append(all, k)
		total += k.count
	}
	if err := rows.Err(); err != nil || total <= most {
		return err
	}
	// From the smallest up: who has less than an equal part of what is left
	// keeps all of it, and the others get an equal part.
	left, share := most, int64(0)
	for i, k := range all {
		share = left / int64(len(all)-i)
		if k.count > share {
			break
		}
		left -= k.count
	}
	for _, k := range all {
		if k.count <= share {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE workspace = ? AND source = ? AND id <=
			(SELECT id FROM alerts WHERE workspace = ? AND source = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			workspace, k.source, workspace, k.source, share); err != nil {
			return err
		}
	}
	return nil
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

// AlertsPage returns limit alerts after the offset newest ones, and how many
// there are.
func (s *Store) AlertsPage(ctx context.Context, workspace string, limit, offset int) (out []model.EnrichedAlert, total int, err error) {
	err = s.read(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM alerts WHERE workspace = ?", workspace).Scan(&total); err != nil {
			return err
		}
		out, err = readRows[model.EnrichedAlert](ctx, tx, "SELECT data FROM alerts WHERE workspace = ? ORDER BY id DESC LIMIT ? OFFSET ?",
			workspace, max(limit, 0), max(offset, 0))
		return err
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: reading alerts: %w", err)
	}
	return out, total, nil
}

// fromTwo changes a version 2 database: alerts get the source they came from as
// a column, and the times of scans are written in full.
func fromTwo(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `ALTER TABLE alerts ADD COLUMN source TEXT NOT NULL DEFAULT '';
		UPDATE alerts SET source = coalesce(json_extract(data, '$.source'), '') WHERE json_valid(data);
		CREATE INDEX alerts_by_source ON alerts (workspace, source, id);`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, taken_at FROM scans")
	if err != nil {
		return err
	}
	defer rows.Close()
	times := map[int64]time.Time{}
	for rows.Next() {
		var id int64
		var at string
		if err := rows.Scan(&id, &at); err != nil {
			return err
		}
		t, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return err
		}
		times[id] = t
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, t := range times {
		if _, err := tx.ExecContext(ctx, "UPDATE scans SET taken_at = ? WHERE id = ?", t.UTC().Format(scanTime), id); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion))
	return err
}
