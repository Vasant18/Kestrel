// Package notify writes findings and alerts to a terminal, to JSON, SARIF and
// CSV, and to webhooks. Names, paths and messages are treated as hostile.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

var (
	_ model.Notifier = (*Terminal)(nil)
	_ model.Notifier = (*JSON)(nil)
	_ model.Notifier = (*SARIF)(nil)
	_ model.Notifier = (*CSV)(nil)
	_ model.Notifier = (*Webhook)(nil)
)

// Longest text shown for each kind of untrusted value, in characters.
const (
	maxName  = 200
	maxTitle = 200
	maxText  = 600
	maxPath  = 300
)

func clean(s string, max int) string { return sanitize.Text(s, max) }

// summary is "2 findings (1 critical, 1 high)". Accepted findings do not count.
func summary(findings []model.Finding) string {
	count := map[int]int{}
	open := 0
	for _, f := range findings {
		if f.Accepted == "" {
			count[model.SeverityRank(f.Severity)]++
			open++
		}
	}
	if open == 0 {
		return "0 findings"
	}
	var parts []string
	for rank, name := range []string{"unknown", "low", "medium", "high", "critical"} {
		if n := count[rank]; n > 0 {
			parts = append([]string{fmt.Sprintf("%d %s", n, name)}, parts...)
		}
	}
	noun := "findings"
	if open == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s (%s)", open, noun, strings.Join(parts, ", "))
}

type findingsDocument struct {
	Kind          string          `json:"kind,omitempty"`
	SchemaVersion int             `json:"schema_version"`
	Complete      bool            `json:"complete"`
	Warnings      []string        `json:"warnings"`
	Findings      []model.Finding `json:"findings"`
}

type alertDocument struct {
	Kind          string              `json:"kind"`
	SchemaVersion int                 `json:"schema_version"`
	Alert         model.EnrichedAlert `json:"alert"`
}

func newFindingsDocument(findings []model.Finding, warnings []string, complete bool) findingsDocument {
	d := findingsDocument{SchemaVersion: 1, Complete: complete, Warnings: warnings, Findings: findings}
	if d.Warnings == nil {
		d.Warnings = []string{}
	}
	if d.Findings == nil {
		d.Findings = []model.Finding{}
	}
	return d
}

// encode is json.Marshal with every unprintable character written as a \u
// escape, so the values are unchanged but cannot act on a terminal.
func encode(v any, indent bool) ([]byte, error) {
	var data []byte
	var err error
	if indent {
		data, err = json.MarshalIndent(v, "", "  ")
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, r := range string(data) {
		// The only control character JSON leaves outside strings here is the
		// new line between indented fields.
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u%04x`, u)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.Bytes(), nil
}
