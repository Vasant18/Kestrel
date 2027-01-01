package notify

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Terminal writes findings and alerts as plain text.
type Terminal struct {
	W        io.Writer
	Labels   map[string]string // node id to label, for attack paths
	Warnings []string
	// Complete must be set when everything could be judged.
	Complete bool
	// Notes are lines under the heading: what was scanned, as whom, and what is
	// not shown.
	Notes []string
	// Empty is what a complete result with no open finding says; "" for
	// "Nothing found.".
	Empty string
	// Cuts are the changes that end the most attack paths.
	Cuts []Cut
	// Limit is how many findings are shown, of the open and of the accepted
	// ones; 0 shows all.
	Limit int
}

// Cut is one connection whose removal ends several findings.
type Cut struct {
	Type     model.EdgeType
	From, To string // labels
	Ends     int    // findings that go away
}

func (t *Terminal) SendFindings(_ context.Context, findings []model.Finding) error {
	var open, accepted []model.Finding
	for _, f := range findings {
		if f.Accepted == "" {
			open = append(open, f)
		} else {
			accepted = append(accepted, f)
		}
	}

	var b strings.Builder
	state := "scan complete"
	if !t.Complete {
		state = "scan INCOMPLETE"
	}
	fmt.Fprintf(&b, "Kestrel: %s, %s\n", summary(findings), state)
	for _, note := range t.Notes {
		fmt.Fprintf(&b, "%s\n", clean(note, maxText))
	}
	for _, w := range t.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", clean(w, maxText))
	}
	if len(open) == 0 {
		switch {
		case !t.Complete:
			b.WriteString("\nNothing found in what could be checked. This is not a clean result.\n")
		case t.Empty != "":
			fmt.Fprintf(&b, "\n%s\n", clean(t.Empty, maxText))
		default:
			b.WriteString("\nNothing found.\n")
		}
	}

	shown := t.first(open)
	severity := ""
	for i, f := range shown {
		if i == 0 || f.Severity != severity {
			severity = f.Severity
			fmt.Fprintf(&b, "\n== %s ==\n", clean(severity, 16))
		}
		t.finding(&b, f)
	}
	if rest := open[len(shown):]; len(rest) > 0 {
		fmt.Fprintf(&b, "\n... %d more not shown: %s\n", len(rest), summary(rest))
	}

	if len(t.Cuts) > 0 {
		b.WriteString("\nChanges that end the most attack paths:\n")
		for _, c := range t.Cuts {
			noun := "findings"
			if c.Ends == 1 {
				noun = "finding"
			}
			fmt.Fprintf(&b, "  remove %s from %s to %s: ends %d %s\n",
				clean(string(c.Type), 32), clean(c.From, maxName), clean(c.To, maxName), c.Ends, noun)
		}
	}

	if len(accepted) > 0 {
		fmt.Fprintf(&b, "\nAccepted by an exception, not counted: %d\n", len(accepted))
		shown := t.first(accepted)
		for _, f := range shown {
			fmt.Fprintf(&b, "  %-8s  %s  %s  (reason: %s)\n", clean(f.Severity, 16), clean(f.RuleID, 32),
				clean(t.subject(f), maxName), clean(f.Accepted, maxName))
		}
		if rest := len(accepted) - len(shown); rest > 0 {
			fmt.Fprintf(&b, "  ... %d more\n", rest)
		}
	}
	_, err := io.WriteString(t.W, b.String())
	return err
}

func (t *Terminal) first(findings []model.Finding) []model.Finding {
	if t.Limit > 0 && len(findings) > t.Limit {
		return findings[:t.Limit]
	}
	return findings
}

// subject names what a finding is about.
func (t *Terminal) subject(f model.Finding) string {
	switch {
	case f.ResourceLabel != "":
		return f.ResourceLabel
	case t.Labels[f.Resource] != "":
		return t.Labels[f.Resource]
	case f.Resource != "":
		return f.Resource
	}
	return f.Title
}

func (t *Terminal) finding(b *strings.Builder, f model.Finding) {
	mark := ""
	if f.Conditional {
		mark = " (conditional)"
	}
	fmt.Fprintf(b, "\n%-8s  %s  %s%s\n", clean(f.Severity, 16), clean(f.RuleID, 32), clean(f.Title, maxTitle), mark)
	if f.Description != "" {
		fmt.Fprintf(b, "  %s\n", clean(f.Description, maxText))
	}
	var about []string
	if f.Category != "" {
		about = append(about, "category: "+clean(f.Category, 32))
	}
	if f.ResourceLabel != "" {
		kind := ""
		if f.ResourceType != "" {
			kind = " (" + clean(strings.ToLower(strings.ReplaceAll(string(f.ResourceType), "_", " ")), 32) + ")"
		}
		about = append(about, "resource: "+clean(f.ResourceLabel, maxName)+kind)
	}
	if len(about) > 0 {
		fmt.Fprintf(b, "  %s\n", strings.Join(about, "  "))
	}
	if len(f.Path) > 1 {
		steps := make([]string, len(f.Path))
		for i, id := range f.Path {
			label := t.Labels[id]
			if label == "" {
				label = id
			}
			steps[i] = clean(label, maxName)
		}
		fmt.Fprintf(b, "  path: %s\n", strings.Join(steps, " -> "))
	}
	if f.Conditional {
		b.WriteString("  conditional: this holds only if a policy condition that Kestrel can not judge is met\n")
	}
	if f.Fix != "" {
		fmt.Fprintf(b, "  fix: %s\n", clean(f.Fix, maxText))
	}
}

func (t *Terminal) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	var b strings.Builder
	at := a.Event.Timestamp
	if a.Activity != nil {
		at = a.Activity.Time
	}
	fmt.Fprintf(&b, "%s  %-8s  %s  %s\n", at.UTC().Format(time.RFC3339),
		clean(a.Severity, 16), clean(a.RuleID, 32), clean(a.Message, maxText))
	if a.Activity != nil {
		for _, line := range activityLines(a) {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	} else {
		e := a.Event
		fmt.Fprintf(&b, "  container: %s  %s  pid: %d  ppid: %d  uid: %d\n",
			containerName(e), about(e), e.PID, e.PPID, e.UID)
	}
	if a.Action != "" {
		fmt.Fprintf(&b, "  kestrel: %s\n", clean(a.Action, maxName))
	}
	fmt.Fprintf(&b, "  blast radius: %s\n", radius(a.BlastRadius))
	_, err := io.WriteString(t.W, b.String())
	return err
}

// about is what the event was about: a file, or the address of a connection.
func about(e model.RuntimeEvent) string {
	if e.Kind == model.EventConnect {
		return "address: " + clean(net.JoinHostPort(e.Address, strconv.Itoa(int(e.Port))), maxName)
	}
	return "file: " + clean(e.Filename, maxPath)
}

func containerName(e model.RuntimeEvent) string {
	switch {
	case e.ContainerName != "":
		return fmt.Sprintf("%s (%s)", clean(e.ContainerName, maxName), clean(model.ShortID(e.ContainerID), 12))
	case e.ContainerID != "":
		return clean(model.ShortID(e.ContainerID), 12)
	}
	return "host"
}

func radius(tags []string) string {
	if len(tags) == 0 {
		return "none"
	}
	out := slices.Clone(tags)
	for i, tag := range out {
		out[i] = clean(tag, 64)
	}
	return strings.Join(out, ", ")
}

// activityLines says who did what of an audit event, leaving out what the log
// did not say.
func activityLines(a model.EnrichedAlert) []string {
	e := a.Activity
	var lines []string
	line := func(pairs ...string) {
		var parts []string
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i+1] != "" {
				parts = append(parts, pairs[i]+": "+clean(pairs[i+1], maxPath))
			}
		}
		if len(parts) > 0 {
			lines = append(lines, strings.Join(parts, "  "))
		}
	}
	yes := func(v *bool, yes, no string) string {
		switch {
		case v == nil:
			return ""
		case *v:
			return yes
		}
		return no
	}
	line("actor", e.Actor, "kind", e.ActorKind, "root", yes(e.Root, "yes", ""), "anonymous", yes(e.Anonymous, "yes", ""))
	line("action", e.Action, "target", e.Target, "result", yes(e.Succeeded, "succeeded", "failed"))
	line("from", e.SourceAddress, "with", e.UserAgent, "mfa", yes(e.MFA, "yes", "no"))
	line("account", e.Account, "region", e.Region, "source", a.Source)
	return lines
}
