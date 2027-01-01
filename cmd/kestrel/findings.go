package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/compliance"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

var errNoScan = errors.New("there is no scan in this database; run: kestrel scan")

func (a app) findings(ctx context.Context, args []string) (int, error) {
	fs := a.flags("findings")
	format := addFormat(fs)
	db := fs.String("db", defaultDB, "database file")
	workspace := fs.String("workspace", graph.DefaultWorkspace, workspaceHelp)
	least := severity(model.SeverityLow)
	fs.Var(&least, "severity", "only findings of this severity or worse")
	var rule, sources list
	fs.Var(&rule, "rule", "only findings of this rule; may be repeated")
	fs.Var(&sources, "source", "only findings that touch this source, as kind:id; may be repeated")
	resource := fs.String("resource", "", "only findings whose resource has this text in its name or id")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if err := checkFormat(*format, formats...); err != nil {
		return 0, err
	}
	for _, s := range sources {
		if _, ok := model.ParseSourceKey(s); !ok {
			return 0, fmt.Errorf("--source is written as kind:id, with a kind of %s", strings.Join(model.SourceKinds, ", "))
		}
	}
	store, err := openExisting(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	e, err := store.LatestEvaluation(ctx, *workspace)
	if err != nil {
		return 0, err
	}
	if e == nil {
		return 0, errNoScan
	}
	scans, err := store.LatestScans(ctx, *workspace)
	if err != nil {
		return 0, err
	}
	g := graph.Assemble(scans)
	shown := slices.DeleteFunc(slices.Clone(e.Findings), func(f model.Finding) bool {
		switch {
		case !least.reaches(f):
			return true
		case len(rule) > 0 && !slices.Contains(rule, f.RuleID):
			return true
		case len(sources) > 0 && !slices.ContainsFunc(sources, func(s string) bool { return g.Touches(f, s) }):
			return true
		}
		return !contains(f.ResourceLabel, *resource) && !contains(f.Resource, *resource)
	})
	o := output{format: *format, graph: g, notes: []string{"judged on " + e.TakenAt.UTC().Format(time.RFC3339)}}
	if hidden := len(e.Findings) - len(shown); hidden > 0 {
		o.notes = append(o.notes, plural(hidden, "finding")+" left out by the filters")
	}
	if err := a.write(ctx, o, e, shown); err != nil {
		return 0, err
	}
	return exitCode(openOnly(shown), least, e.Complete), nil
}

func contains(s, part string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(part))
}

func (a app) report(ctx context.Context, args []string) (int, error) {
	fs := a.flags("report")
	framework := fs.String("framework", "", "framework to report on, see --list")
	names := fs.Bool("list", false, "list the frameworks")
	format := fs.String("format", "text", "output: text, csv or json")
	db := fs.String("db", defaultDB, "database file")
	workspace := fs.String("workspace", graph.DefaultWorkspace, workspaceHelp)
	rulesFile := fs.String("rules", "", rulesHelp)
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if *names {
		for _, f := range compliance.Frameworks() {
			if _, err := fmt.Fprintf(a.stdout, "%-20s %s\n", f.ID, f.Name); err != nil {
				return 0, err
			}
		}
		return exitOK, nil
	}
	if *framework == "" {
		return 0, errors.New("report needs --framework; the names are listed by: kestrel report --list")
	}
	if err := checkFormat(*format, "text", "csv", "json"); err != nil {
		return 0, err
	}
	set, err := loadRules(*rulesFile, "report", judges, judgingRules)
	if err != nil {
		return 0, err
	}
	// A name that is wrong is refused before the database is looked at.
	if _, err := compliance.Judge(*framework, set, nil, time.Time{}, false); err != nil {
		return 0, err
	}
	store, err := openExisting(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	scans, err := store.LatestScans(ctx, *workspace)
	if err != nil {
		return 0, err
	}
	if len(scans) == 0 {
		return 0, errNoScan
	}
	// Judged again, so that the checks are those of the rules given here.
	_, e := graph.Judge(scans, set, time.Now())
	r, err := compliance.Judge(*framework, set, e.Checks, e.TakenAt, e.Complete)
	if err != nil {
		return 0, err
	}
	write := r.WriteText
	switch *format {
	case "csv":
		write = r.WriteCSV
	case "json":
		write = r.WriteJSON
	}
	if err := write(a.stdout); err != nil {
		return 0, fmt.Errorf("writing the report: %w", err)
	}
	return exitOK, nil
}
