package compliance

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// The writers print only what the catalogues, the rule ids and the counts hold,
// none of which comes from a scanned resource.

// label is the status as a person reads it.
func (c Control) label() string {
	switch {
	case c.Status == StatusPass && c.Partial:
		return "pass (partly checked)"
	case c.Status == StatusNoResources:
		return "no resources"
	case c.Status == StatusNotCovered:
		return "not covered"
	}
	return string(c.Status)
}

// Summary says how many controls are covered. It is the first line of a report.
func (r *Report) Summary() string {
	if r.ListPartial {
		return fmt.Sprintf("%s: Kestrel covers %d of the %d controls listed here; the list is not the whole framework.",
			r.Framework.Name, r.Covered, r.Total)
	}
	return fmt.Sprintf("%s: Kestrel covers %d of %d controls.", r.Framework.Name, r.Covered, r.Total)
}

// WriteText writes the report for a person.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	b.WriteString(r.Summary() + "\n")
	if !r.Complete {
		b.WriteString("The evaluation was INCOMPLETE: a pass or \"no resources\" speaks only for what could be read.\n")
	}
	if !r.TakenAt.IsZero() {
		fmt.Fprintf(&b, "Judged %s\n", r.TakenAt.UTC().Format(time.RFC3339))
	}
	partly := 0
	for _, c := range r.Controls {
		if c.Status == StatusPass && c.Partial {
			partly++
		}
	}
	fmt.Fprintf(&b, "fail %d, unknown %d, pass %d, pass (partly checked) %d, no resources %d, not covered %d, total %d\n",
		r.Counts[StatusFail], r.Counts[StatusUnknown], r.Counts[StatusPass]-partly, partly,
		r.Counts[StatusNoResources], r.Counts[StatusNotCovered], r.Total)
	if r.Note != "" {
		b.WriteString(r.Note + "\n")
	}
	b.WriteByte('\n')
	for _, c := range r.Controls {
		fmt.Fprintf(&b, "%-10s %-22s %s", c.ID, c.label(), c.Title)
		var facts []string
		if c.Failed > 0 {
			facts = append(facts, fmt.Sprintf("%d failed", c.Failed))
		}
		if c.Unknown > 0 {
			facts = append(facts, fmt.Sprintf("%d not judged", c.Unknown))
		}
		if c.Accepted > 0 {
			facts = append(facts, fmt.Sprintf("%d accepted by exception", c.Accepted))
		}
		if len(c.Rules) > 0 {
			rules := "rules " + strings.Join(c.Rules, " ")
			if len(facts) > 0 {
				rules = strings.Join(facts, ", ") + "; " + rules
			}
			fmt.Fprintf(&b, "  [%s]", rules)
		}
		b.WriteByte('\n')
	}
	b.WriteString("\nA pass means only that the listed rules found nothing wrong. This is not an audit.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON writes the report as one document.
func (r *Report) WriteJSON(w io.Writer) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("compliance: %w", err)
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// WriteCSV writes one row for each control. Every row says whether the
// evaluation and the list of controls are complete, because a table has no
// other place for it.
func (r *Report) WriteCSV(w io.Writer) error {
	out := csv.NewWriter(w)
	rows := [][]string{{"framework", "control", "status", "partly_checked", "failed", "accepted", "unknown",
		"rules", "description", "controls_covered", "controls_total", "evaluation_complete", "list_complete"}}
	for _, c := range r.Controls {
		rows = append(rows, []string{
			r.Framework.ID, c.ID, string(c.Status), strconv.FormatBool(c.Partial),
			strconv.Itoa(c.Failed), strconv.Itoa(c.Accepted), strconv.Itoa(c.Unknown),
			strings.Join(c.Rules, " "), c.Title,
			strconv.Itoa(r.Covered), strconv.Itoa(r.Total),
			strconv.FormatBool(r.Complete), strconv.FormatBool(!r.ListPartial),
		})
	}
	for _, row := range rows {
		for i, v := range row {
			row[i] = cell(v)
		}
		if err := out.Write(row); err != nil {
			return fmt.Errorf("compliance: %w", err)
		}
	}
	out.Flush()
	if err := out.Error(); err != nil {
		return fmt.Errorf("compliance: %w", err)
	}
	return nil
}

// cell keeps a spreadsheet from reading a value as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
