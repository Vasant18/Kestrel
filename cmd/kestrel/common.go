package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/notify"
	"github.com/Vasant18/Kestrel/internal/rules"
)

const (
	defaultDB      = "./kestrel.db"
	webhookEnv     = "KESTREL_WEBHOOK"
	webhookHelp    = "URL to post to; " + webhookEnv + " keeps a token out of the process list"
	tokenEnv       = "KESTREL_HUB_TOKEN"
	dockerHostHelp = "unix:// address of Docker (default DOCKER_HOST, then the local socket)"
	rulesHelp      = "rules file (default the built-in rules)"
	workspaceHelp  = "workspace of a hub's database"
	maxTokenFile   = 4096
)

var severities = []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// severity is a flag that holds one of the four severities.
type severity string

func (s *severity) String() string { return string(*s) }

func (s *severity) Set(v string) error {
	v = strings.ToUpper(v)
	if !slices.Contains(severities, v) {
		return errors.New("must be critical, high, medium or low")
	}
	*s = severity(v)
	return nil
}

// reaches reports whether a finding is at least this bad.
func (s severity) reaches(f model.Finding) bool {
	return model.SeverityRank(f.Severity) >= model.SeverityRank(string(s))
}

// openExisting is for commands that only read. They do not leave an empty
// database behind when the path is wrong.
func openExisting(path string) (*graph.Store, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("there is no database there; make one with kestrel scan, or name it with --db")
		}
		return nil, fmt.Errorf("the database: %w", err)
	}
	return graph.Open(path)
}

// webhook returns nil when none is configured.
func (a app) webhook(flagValue string) (*notify.Webhook, error) {
	url := flagValue
	if url == "" {
		url = a.getenv(webhookEnv)
	}
	if url == "" {
		return nil, nil
	}
	return notify.NewWebhook(url)
}

type hubFlags struct{ address, tokenFile *string }

func addHubFlags(fs *flag.FlagSet) hubFlags {
	return hubFlags{
		address:   fs.String("hub", "", "address of a Kestrel hub to send the results to; the token comes from "+tokenEnv),
		tokenFile: fs.String("hub-token-file", "", "file with the hub's token, instead of "+tokenEnv),
	}
}

// client returns nil when no hub is configured.
func (h hubFlags) client(a app) (*hub.Client, error) {
	if *h.address == "" {
		if *h.tokenFile != "" {
			return nil, errors.New("--hub-token-file needs --hub")
		}
		return nil, nil
	}
	token := a.getenv(tokenEnv)
	if *h.tokenFile != "" {
		f, err := os.Open(*h.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("the hub's token: %w", err)
		}
		defer f.Close()
		buf := make([]byte, maxTokenFile)
		n, err := f.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("the hub's token: %w", err)
		}
		token = string(buf[:n])
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("--hub needs a token in %s or --hub-token-file", tokenEnv)
	}
	return hub.NewClient(*h.address, token)
}

// output is how findings are written.
type output struct {
	format string
	graph  *graph.Graph // gives the names of what is on a path
	notes  []string     // printed under the heading, in a table only
	empty  string       // said in a table when nothing at all was found
}

var formats = []string{"table", "json", "csv", "sarif"}

func addFormat(fs *flag.FlagSet) *string {
	return fs.String("format", "table", "output: table, json, csv or sarif")
}

func checkFormat(format string, allowed ...string) error {
	if !slices.Contains(allowed, format) {
		last := len(allowed) - 1
		return fmt.Errorf("--format must be %s or %s", strings.Join(allowed[:last], ", "), allowed[last])
	}
	return nil
}

// write writes some findings of an evaluation.
func (a app) write(ctx context.Context, o output, e *graph.Evaluation, shown []model.Finding) error {
	labels, properties := map[string]string{}, map[string]map[string]any{}
	for _, n := range o.graph.Nodes() {
		labels[n.ID], properties[n.ID] = n.Label, n.Properties
	}
	var w model.Notifier
	switch o.format {
	case "json":
		w = &notify.JSON{W: a.stdout, Warnings: e.Warnings, Complete: e.Complete}
	case "csv":
		w = &notify.CSV{W: a.stdout, Labels: labels, Warnings: e.Warnings, Complete: e.Complete}
	case "sarif":
		w = &notify.SARIF{W: a.stdout, Labels: labels, Properties: properties, Warnings: e.Warnings, Complete: e.Complete, Version: version}
	default:
		w = &notify.Terminal{W: a.stdout, Labels: labels, Warnings: e.Warnings, Complete: e.Complete,
			Notes: o.notes, Empty: o.empty, Cuts: cutsFor(e.Cuts, shown)}
	}
	if err := w.SendFindings(ctx, shown); err != nil {
		return fmt.Errorf("writing the result: %w", err)
	}
	return nil
}

// cutsFor counts only the findings that are shown.
func cutsFor(cuts []graph.Cut, shown []model.Finding) []notify.Cut {
	var out []notify.Cut
	for _, c := range cuts {
		ends := 0
		for _, f := range shown {
			if slices.Contains(c.Findings, f.ID) {
				ends++
			}
		}
		if ends > 0 {
			out = append(out, notify.Cut{Type: c.Type, From: c.FromLabel, To: c.ToLabel, Ends: ends})
		}
	}
	return out
}

// loadRules refuses a set in which none of the needed kinds of rule is present:
// with nothing to judge, everything would read as clean.
func loadRules(file, command string, has func(*rules.Set) bool, needed string) (*rules.Set, error) {
	set, err := rules.Load(file)
	if err != nil {
		return nil, err
	}
	if !has(set) {
		return nil, fmt.Errorf("rules: the file has no %s, so %s has nothing to judge", needed, command)
	}
	return set, nil
}

// judgeAgain judges all that was scanned in a workspace and keeps the result.
func judgeAgain(ctx context.Context, store *graph.Store, workspace string, set *rules.Set) (*graph.Graph, *graph.Evaluation, error) {
	scans, err := store.LatestScans(ctx, workspace)
	if err != nil {
		return nil, nil, err
	}
	g, result := graph.Judge(scans, set, time.Now())
	return g, result, store.SaveEvaluation(ctx, workspace, result)
}

func judges(s *rules.Set) bool { return len(s.Static)+len(s.Posture)+len(s.Paths) > 0 }

const judgingRules = "static_rules, posture_rules or path_rules"

// exitCode says what an evaluation means for whoever started the program.
func exitCode(found []model.Finding, failOn severity, complete bool) int {
	switch {
	case slices.ContainsFunc(found, failOn.reaches):
		return exitFindings
	case !complete:
		return exitIncomplete
	}
	return exitOK
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
