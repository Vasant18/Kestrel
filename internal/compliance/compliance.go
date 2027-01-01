// Package compliance says, for one framework, what Kestrel's rules found out
// about each of its controls.
//
// The catalogues hold control ids and short descriptions in Kestrel's own words,
// never the text of a framework. A report speaks only for what the rules check:
// it is not an audit.
package compliance

import (
	"fmt"
	"slices"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Status is what the rules say about one control.
type Status string

const (
	StatusPass        Status = "pass"
	StatusFail        Status = "fail"
	StatusUnknown     Status = "unknown"
	StatusNoResources Status = "no_resources"
	StatusNotCovered  Status = "not_covered"
)

// statuses is the order in which totals are written.
var statuses = []Status{StatusFail, StatusUnknown, StatusPass, StatusNoResources, StatusNotCovered}

// Framework names one catalogue.
type Framework struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Control is one control of a framework and what was found out about it.
type Control struct {
	ID     string `json:"id"`
	Title  string `json:"title"` // what the control asks, in Kestrel's words
	Status Status `json:"status"`
	// Partial means the rules can check only part of the control, so a pass
	// says less than the whole control asks.
	Partial  bool     `json:"partial,omitempty"`
	Rules    []string `json:"rules,omitempty"`
	Failed   int      `json:"failed,omitempty"`   // resources, without an exception
	Accepted int      `json:"accepted,omitempty"` // failures an exception covers
	Unknown  int      `json:"unknown,omitempty"`  // resources that could not be judged
}

// Report is one framework as judged by one evaluation.
type Report struct {
	Framework Framework `json:"framework"`
	TakenAt   time.Time `json:"taken_at"`
	// Complete is false when the scans or the evaluation missed something.
	Complete bool           `json:"complete"`
	Total    int            `json:"controls_total"`
	Covered  int            `json:"controls_covered"`
	Counts   map[Status]int `json:"counts"` // adds up to Total
	// ListPartial means the catalogue does not list every control of the
	// framework, so Total is not the framework's own number.
	ListPartial bool      `json:"list_partial,omitempty"`
	Note        string    `json:"note,omitempty"` // where the control ids come from
	Controls    []Control `json:"controls"`
}

// Frameworks lists the catalogues, sorted by id.
func Frameworks() []Framework {
	all, err := catalogues()
	if err != nil {
		return nil // the tests load every catalogue
	}
	out := make([]Framework, 0, len(all))
	for _, c := range all {
		out = append(out, Framework{ID: c.Name, Name: c.Title})
	}
	return out
}

// mapped holds, for each control, the rules that help to judge it. Only static,
// posture and path rules judge resources. A rule on events or on programs says
// what happened and not how things are, so it covers no control.
func mapped(framework string, set *rules.Set) map[string][]string {
	out := map[string][]string{}
	for _, r := range set.All() {
		if r.Kind != rules.KindStatic && r.Kind != rules.KindPosture && r.Kind != rules.KindPath {
			continue
		}
		for _, id := range r.Controls[framework] {
			if !slices.Contains(out[id], r.ID) {
				out[id] = append(out[id], r.ID)
			}
		}
	}
	return out
}

// Judge builds the report of one framework from the checks of an evaluation.
// complete says whether the evaluation judged everything.
func Judge(framework string, set *rules.Set, checks []model.Check, takenAt time.Time, complete bool) (*Report, error) {
	all, err := catalogues()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(c catalogue) bool { return c.Name == framework })
	if i < 0 {
		return nil, fmt.Errorf("compliance: unknown framework; the known ones are %s", names(all))
	}
	if set == nil {
		return nil, fmt.Errorf("compliance: there are no rules")
	}
	c := all[i]

	judged := map[string]model.Check{}
	for _, check := range checks {
		sum := judged[check.RuleID]
		sum.Passed += check.Passed
		sum.Failed += check.Failed
		sum.Unknown += check.Unknown
		sum.Accepted += check.Accepted
		judged[check.RuleID] = sum
	}

	r := &Report{
		Framework: Framework{ID: c.Name, Name: c.Title},
		TakenAt:   takenAt.UTC(), Complete: complete,
		Total: len(c.Controls), ListPartial: c.Listed == listedPartial, Note: c.Note,
		Counts: map[Status]int{}, Controls: make([]Control, 0, len(c.Controls)),
	}
	for _, s := range statuses {
		r.Counts[s] = 0
	}
	byControl := mapped(framework, set)
	for _, entry := range c.Controls {
		control := judge(entry, byControl[entry.ID], judged)
		control.Partial = control.Partial || c.Partial
		r.Counts[control.Status]++
		if control.Status != StatusNotCovered {
			r.Covered++
		}
		r.Controls = append(r.Controls, control)
	}
	return r, nil
}

// judge gives one control its status. ruleIDs are the rules mapped to it.
func judge(entry entry, ruleIDs []string, judged map[string]model.Check) Control {
	c := Control{ID: entry.ID, Title: entry.Text, Partial: entry.Partial, Rules: ruleIDs}
	if len(ruleIDs) == 0 {
		c.Status = StatusNotCovered
		return c
	}
	passed, empty, missing := 0, false, false
	for _, id := range ruleIDs {
		check, ok := judged[id]
		if !ok {
			missing = true // the rule was not part of the evaluation
			continue
		}
		passed += check.Passed
		c.Failed += check.Failed
		c.Unknown += check.Unknown
		c.Accepted += check.Accepted
		empty = empty || check.Passed+check.Failed+check.Unknown+check.Accepted == 0
	}
	switch {
	case c.Failed > 0:
		c.Status = StatusFail
	case c.Unknown > 0 || missing:
		c.Status = StatusUnknown
	case passed+c.Accepted == 0:
		c.Status = StatusNoResources
	default:
		c.Status = StatusPass
		// Some of the rules had nothing to look at, such as those for a cloud
		// that is not scanned. The pass is then only for part of the checks.
		c.Partial = c.Partial || empty
	}
	return c
}
