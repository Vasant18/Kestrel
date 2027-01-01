package hub

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/Vasant18/Kestrel/internal/model"
)

// What one collector saw of one resource can be more than a hub takes: a
// thousand published ports, a very long condition. The client cuts such a value
// to fit and says so in the scan, which is then incomplete. Without that the
// whole scan would be refused, and the older one would go on standing for it.

const (
	maxNotes = 20      // warnings about cuts, one for each value
	maxSent  = 3 << 20 // bytes of one node or edge as sent; the hub takes maxElement
)

type cutter struct {
	notes []string
	more  int
}

func (c *cutter) note(what, of string) {
	if len(c.notes) < maxNotes {
		c.notes = append(c.notes, fmt.Sprintf("the push to the hub cut %s of %s to fit its limits", what, cut(of, 500)))
		return
	}
	c.more++
}

// fit returns the scan as the hub takes it. The scan given is not changed.
func fit(scan *model.Scan) *model.Scan {
	out := *scan
	c := &cutter{}
	out.Source.Label = cut(out.Source.Label, maxText)
	out.Nodes = slices.Clone(scan.Nodes)
	for i := range out.Nodes {
		n := &out.Nodes[i]
		if len(n.Label) > maxText {
			n.Label = cut(n.Label, maxText)
			c.note("the label", n.ID)
		}
		n.Properties = c.properties(n.Properties, n.ID)
	}
	out.Edges = slices.Clone(scan.Edges)
	for i := range out.Edges {
		e := &out.Edges[i]
		e.Properties = c.properties(e.Properties, fmt.Sprintf("the edge %s %s %s", e.From, e.Type, e.To))
	}

	out.Warnings = nil
	if len(c.notes) > 0 {
		out.Complete = false
		out.Warnings = c.notes
		if c.more > 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("and %d more values were cut to fit the hub's limits", c.more))
		}
	}
	for _, w := range scan.Warnings {
		out.Warnings = append(out.Warnings, cut(w, maxText))
	}
	if len(out.Warnings) > maxList {
		out.Warnings = append(out.Warnings[:maxList-1], "more warnings were left out of the push")
	}
	return &out
}

// properties returns p, or a copy of it with what was too long cut.
func (c *cutter) properties(p map[string]any, of string) map[string]any {
	var out map[string]any
	set := func(name string, value any) {
		if out == nil {
			out = maps.Clone(p)
		}
		out[name] = value
		c.note("property "+name, of)
	}
	long := func(s string) bool { return len(s) > maxText }
	size := 0
	for _, name := range slices.Sorted(maps.Keys(p)) {
		if s, ok := p[name].(string); ok {
			if long(s) {
				set(name, cut(s, maxText))
			}
			size += min(len(s), maxText)
			continue
		}
		list := model.Strings(p, name)
		if len(list) > maxList || slices.ContainsFunc(list, long) {
			list = slices.Clone(list[:min(len(list), maxList)])
			for i, s := range list {
				list[i] = cut(s, maxText)
			}
			set(name, list)
		}
		for _, s := range list {
			size += len(s) + 3
		}
	}
	// Each value fits; all of them together have a limit too. Encoding may
	// make six bytes of one, so only what comes near is measured.
	if size*6 < maxSent {
		return orOriginal(out, p)
	}
	for encoded(orOriginal(out, p)) > maxSent {
		now := orOriginal(out, p)
		longest, most := "", 0
		for _, name := range slices.Sorted(maps.Keys(now)) {
			if list := model.Strings(now, name); len(list) > 0 && encoded(list) > most {
				longest, most = name, encoded(list)
			}
		}
		if longest == "" {
			break
		}
		list := model.Strings(now, longest)
		set(longest, slices.Clone(list[:len(list)/2]))
	}
	return orOriginal(out, p)
}

func orOriginal(changed, original map[string]any) map[string]any {
	if changed != nil {
		return changed
	}
	return original
}

func encoded(v any) int {
	data, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(data)
}

// fitAlert cuts an alert until the hub takes it, and returns its size.
func fitAlert(a model.EnrichedAlert) (model.EnrichedAlert, int) {
	size := encoded(a)
	for most := maxText; most >= 64; most /= 4 {
		if size <= maxAlert && len(a.BlastRadius) <= maxBlast && !slices.ContainsFunc(texts(&a), func(s *string) bool { return len(*s) > maxText }) {
			break
		}
		if a.Activity != nil {
			activity := *a.Activity
			a.Activity = &activity
		}
		a.BlastRadius = slices.Clone(a.BlastRadius[:min(len(a.BlastRadius), max(8, most/128))])
		for _, s := range texts(&a) {
			*s = cut(*s, most)
		}
		size = encoded(a)
	}
	return a, size
}

// texts are the strings of an alert that can be long. The source is not one of
// them: it has to stay the token's.
func texts(a *model.EnrichedAlert) []*string {
	e := &a.Event
	out := []*string{&a.RuleID, &a.Message, &a.Action, &e.Kind, &e.Comm, &e.Filename, &e.Address, &e.ContainerID, &e.ContainerName}
	if v := a.Activity; v != nil {
		out = append(out, &v.ID, &v.Provider, &v.Account, &v.Region, &v.Action, &v.Actor, &v.ActorKind, &v.SourceAddress, &v.UserAgent, &v.Target)
	}
	for i := range a.BlastRadius {
		out = append(out, &a.BlastRadius[i])
	}
	return out
}

// cut shortens a text to at most max bytes, between two characters.
func cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max - 3
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
