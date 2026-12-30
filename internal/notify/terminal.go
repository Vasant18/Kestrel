package notify

import (
	"context"
	"fmt"
	"io"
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
	// Docker is the address that was scanned, "" to leave the line out, and
	// Containers how many were found there.
	Docker     string
	Containers int
}

func (t *Terminal) SendFindings(_ context.Context, findings []model.Finding) error {
	var b strings.Builder
	state := "scan complete"
	if !t.Complete {
		state = "scan INCOMPLETE"
	}
	fmt.Fprintf(&b, "Kestrel: %s, %s\n", summary(findings), state)
	if t.Docker != "" {
		noun := "containers"
		if t.Containers == 1 {
			noun = "container"
		}
		fmt.Fprintf(&b, "%d running %s found on %s\n", t.Containers, noun, clean(t.Docker, maxPath))
	}
	for _, w := range t.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", clean(w, maxText))
	}
	if len(findings) == 0 {
		switch {
		case !t.Complete:
			b.WriteString("\nNothing found in what could be checked. This is not a clean result.\n")
		case t.Docker != "" && t.Containers == 0:
			b.WriteString("\nNo containers were running, so there was nothing to check.\n")
		default:
			b.WriteString("\nNo toxic combinations found.\n")
		}
	}
	for _, f := range findings {
		fmt.Fprintf(&b, "\n%-8s  %s  %s\n", clean(f.Severity, 16), clean(f.RuleID, 32), clean(f.Title, maxTitle))
		if f.Description != "" {
			fmt.Fprintf(&b, "  %s\n", clean(f.Description, maxText))
		}
		if len(f.Path) > 0 {
			steps := make([]string, len(f.Path))
			for i, id := range f.Path {
				label := t.Labels[id]
				if label == "" {
					label = id
				}
				steps[i] = clean(label, maxName)
			}
			fmt.Fprintf(&b, "  path: %s\n", strings.Join(steps, " -> "))
		}
	}
	_, err := io.WriteString(t.W, b.String())
	return err
}

func (t *Terminal) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	e := a.Event
	container := "host"
	switch {
	case e.ContainerName != "":
		container = fmt.Sprintf("%s (%s)", clean(e.ContainerName, maxName), clean(model.ShortID(e.ContainerID), 12))
	case e.ContainerID != "":
		container = clean(model.ShortID(e.ContainerID), 12)
	}
	radius := make([]string, len(a.BlastRadius))
	for i, tag := range a.BlastRadius {
		radius[i] = clean(tag, 64)
	}
	if len(radius) == 0 {
		radius = []string{"none"}
	}
	_, err := fmt.Fprintf(t.W, "%s  %-8s  %s  %s\n  container: %s  file: %s  pid: %d  ppid: %d  uid: %d\n  blast radius: %s\n",
		e.Timestamp.UTC().Format(time.RFC3339), clean(a.Severity, 16), clean(a.RuleID, 32), clean(a.Message, maxText),
		container, clean(e.Filename, maxPath), e.PID, e.PPID, e.UID,
		strings.Join(radius, ", "))
	return err
}
