package notify

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// CSV writes findings as a table, one row each, for spreadsheets.
type CSV struct {
	W        io.Writer
	Labels   map[string]string // node id to label, for attack paths
	Warnings []string
	// Complete must be set when everything could be judged.
	Complete bool
}

var csvHeader = []string{"id", "rule_id", "severity", "title", "category", "resource", "resource_label",
	"resource_type", "source", "description", "fix", "controls", "conditional", "accepted",
	"first_seen", "detected_at", "path"}

// maxCell is far below what a spreadsheet holds in one cell.
const maxCell = 2000

// SendFindings writes the header and the rows. A table has no other place to say
// that a scan missed something, so an incomplete one adds a row for each
// warning, with "incomplete" as the rule.
func (c *CSV) SendFindings(_ context.Context, findings []model.Finding) error {
	out := csv.NewWriter(c.W)
	write := func(row []string) error {
		for i, v := range row {
			row[i] = cell(v)
		}
		return out.Write(row)
	}
	if err := write(slices.Clone(csvHeader)); err != nil {
		return err
	}
	for _, f := range findings {
		var controls []string
		for _, framework := range slices.Sorted(maps.Keys(f.Controls)) {
			controls = append(controls, framework+": "+strings.Join(f.Controls[framework], " "))
		}
		steps := make([]string, len(f.Path))
		for i, id := range f.Path {
			steps[i] = id
			if c.Labels[id] != "" {
				steps[i] = c.Labels[id]
			}
		}
		if err := write([]string{
			f.ID, f.RuleID, f.Severity, f.Title, f.Category, f.Resource, f.ResourceLabel,
			string(f.ResourceType), f.Source, f.Description, f.Fix, strings.Join(controls, "; "),
			strconv.FormatBool(f.Conditional), f.Accepted, when(f.FirstSeen), when(f.DetectedAt),
			strings.Join(steps, " -> "),
		}); err != nil {
			return err
		}
	}
	if !c.Complete {
		warnings := c.Warnings
		if len(warnings) == 0 {
			warnings = []string{"the scan was incomplete"}
		}
		for _, warning := range warnings {
			row := make([]string, len(csvHeader))
			row[1], row[3] = "incomplete", warning
			if err := write(row); err != nil {
				return err
			}
		}
	}
	out.Flush()
	return out.Error()
}

// SendAlert fails: the table is of findings.
func (c *CSV) SendAlert(context.Context, model.EnrichedAlert) error {
	return errors.New("csv output does not carry alerts")
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// cell cleans one value and keeps a spreadsheet from reading it as a formula: a
// value that starts like one, also after spaces, gets a quote in front.
func cell(s string) string {
	out := clean(s, maxCell)
	start := strings.TrimLeft(s, "  ")
	for _, prefix := range []string{"=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠"} {
		if strings.HasPrefix(start, prefix) {
			return "'" + out
		}
	}
	return out
}
