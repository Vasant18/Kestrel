package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// upgradedSource stands for the host whose scans are in a version 1 database,
// which did not say which host that was.
var upgradedSource = model.Source{Kind: model.SourceDocker, ID: "before-upgrade", Label: "before the upgrade"}

// upgrade changes a version 1 database, which held whole snapshots of one Docker
// host. The newest snapshot becomes a scan, and the findings of each become an
// evaluation, so that a finding keeps the time it was first seen.
func upgrade(ctx context.Context, tx *sql.Tx) error {
	type snapshot struct {
		id       int64
		at       time.Time
		complete bool
		warnings []string
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, taken_at, complete, warnings FROM snapshots ORDER BY id")
	if err != nil {
		return err
	}
	defer rows.Close()
	var all []snapshot
	for rows.Next() {
		var s snapshot
		var at, warnings string
		if err := rows.Scan(&s.id, &at, &s.complete, &warnings); err != nil {
			return err
		}
		if s.at, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(warnings), &s.warnings); err != nil {
			return err
		}
		all = append(all, s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var evaluations []*Evaluation
	var newest *model.Scan
	for i, s := range all {
		e := &Evaluation{TakenAt: s.at, Complete: s.complete, Warnings: s.warnings}
		if e.Findings, err = readRows[model.Finding](ctx, tx, "SELECT data FROM findings WHERE snapshot_id = ? ORDER BY seq", s.id); err != nil {
			return err
		}
		for j := range e.Findings {
			f := &e.Findings[j]
			f.Source = upgradedSource.Key()
			f.ResourceType = model.NodeContainer
			if at := slices.IndexFunc(f.Path, func(id string) bool { return model.ContainerIDFromNode(id) != "" }); at >= 0 {
				f.Resource = f.Path[at]
			}
		}
		evaluations = append(evaluations, e)
		if i < len(all)-1 {
			continue
		}
		newest = &model.Scan{Source: upgradedSource, TakenAt: s.at, Complete: s.complete, Warnings: s.warnings}
		if newest.Nodes, err = readRows[model.Node](ctx, tx, "SELECT data FROM nodes WHERE snapshot_id = ? ORDER BY seq", s.id); err != nil {
			return err
		}
		if newest.Edges, err = readRows[model.Edge](ctx, tx, "SELECT data FROM edges WHERE snapshot_id = ? ORDER BY seq", s.id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE alerts RENAME TO old_alerts;
		DROP TABLE nodes; DROP TABLE edges; DROP TABLE findings; DROP TABLE snapshots;`); err != nil {
		return err
	}
	if err := createTables(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alerts (id, workspace, data) SELECT id, ?, data FROM old_alerts`, DefaultWorkspace); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DROP TABLE old_alerts"); err != nil {
		return err
	}
	if newest != nil {
		if err := saveScan(ctx, tx, DefaultWorkspace, newest); err != nil {
			return err
		}
	}
	for _, e := range evaluations {
		if err := saveEvaluation(ctx, tx, DefaultWorkspace, e); err != nil {
			return err
		}
	}
	return nil
}
