package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

// target is one account, cluster, machine or repository to scan.
type target struct {
	model.Collector
	notes []string // what is worth saying about how it is read; never a credential
}

type opener func(ctx context.Context, operand string) ([]target, error)

// source is what the word after "scan" names.
type source struct {
	name    string
	operand string // what has to follow the name, "" for nothing
	what    string
	// add adds the flags of the source to the common ones. What it returns runs
	// after they are parsed.
	add func(a app, fs *flag.FlagSet) opener
}

// pickSource takes the source and its operand from the front of the arguments.
// A source is only ever used when it is named: without one it is Docker, and no
// login of a cloud or a cluster is looked for.
func pickSource(args []string) (s source, operand string, rest []string, err error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return sources[0], "", args, nil
	}
	i := slices.IndexFunc(sources, func(s source) bool { return s.name == args[0] })
	if i < 0 {
		// Not echoed: a misplaced argument may be a webhook URL.
		names := make([]string, len(sources))
		for i, s := range sources {
			names[i] = s.name
		}
		return source{}, "", nil, fmt.Errorf("scan does not know that source; it is one of %s", strings.Join(names, ", "))
	}
	s, rest = sources[i], args[1:]
	if s.operand == "" || len(rest) > 0 && isHelp(rest[0]) {
		return s, "", rest, nil
	}
	if len(rest) == 0 || rest[0] == "" || strings.HasPrefix(rest[0], "-") {
		return source{}, "", nil, fmt.Errorf("say what to scan first: kestrel scan %s %s [flags]", s.name, s.operand)
	}
	return s, rest[0], rest[1:], nil
}

func isHelp(arg string) bool {
	return slices.Contains([]string{"-h", "--h", "-help", "--help"}, arg)
}

func (a app) scan(ctx context.Context, args []string) (int, error) {
	src, operand, rest, err := pickSource(args)
	if err != nil {
		return 0, err
	}
	fs := a.flags(strings.TrimSpace("scan " + src.name + " " + src.operand))
	format := addFormat(fs)
	db := fs.String("db", defaultDB, "database file")
	hook := fs.String("webhook", "", webhookHelp)
	rulesFile := fs.String("rules", "", rulesHelp)
	failOn := severity(model.SeverityLow)
	fs.Var(&failOn, "fail-on", "exit 1 only for findings of this severity or worse")
	hubs := addHubFlags(fs)
	open := src.add(a, fs)
	if err := parse(fs, rest); err != nil {
		return 0, err
	}

	// Everything that can be wrong is checked before a scan that takes minutes.
	if err := checkFormat(*format, formats...); err != nil {
		return 0, err
	}
	set, err := loadRules(*rulesFile, "scan", judges, judgingRules)
	if err != nil {
		return 0, err
	}
	webhook, err := a.webhook(*hook)
	if err != nil {
		return 0, err
	}
	hub, err := hubs.client(a)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	targets, err := open(ctx, operand)
	if err != nil {
		return 0, err
	}

	// One account that can not be read does not hide the others, but the run fails.
	var failures []error
	var keys, notes []string
	anything := false
	for _, t := range targets {
		scan, err := t.Scan(ctx)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err := store.SaveScan(ctx, graph.DefaultWorkspace, scan); err != nil {
			return 0, err
		}
		keys = append(keys, scan.Source.Key())
		notes = append(notes, t.notes...)
		note, some := about(scan)
		notes, anything = append(notes, note), anything || some
		if hub == nil {
			continue
		}
		if err := hub.PushScan(ctx, scan); err != nil {
			failures = append(failures, fmt.Errorf("the scan is in the local database but did not reach the hub: %w", err))
		} else {
			notes = append(notes, "sent to the hub, which judges it together with its other sources")
		}
	}
	if len(keys) == 0 {
		return 0, errors.Join(failures...)
	}

	g, result, err := judgeAgain(ctx, store, graph.DefaultWorkspace, set)
	if err != nil {
		return 0, err
	}
	shown := slices.DeleteFunc(slices.Clone(result.Findings), func(f model.Finding) bool {
		return !slices.ContainsFunc(keys, func(key string) bool { return g.Touches(f, key) })
	})
	unaccepted := openOnly(shown)
	if others := len(result.Open()) - len(unaccepted); others > 0 {
		notes = append(notes, plural(others, "more finding")+" on what was scanned before; see them with: kestrel findings")
	}
	o := output{format: *format, graph: g, notes: notes}
	if !anything {
		o.empty = "There was nothing there to check."
	}
	if err := a.write(ctx, o, result, shown); err != nil {
		return 0, err
	}

	// A clean, complete scan is not worth a message.
	if webhook != nil && (len(unaccepted) > 0 || !result.Complete) {
		webhook.Warnings, webhook.Complete = result.Warnings, result.Complete
		if err := webhook.SendFindings(ctx, unaccepted); err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return 0, errors.Join(failures...)
	}
	return exitCode(unaccepted, failOn, result.Complete), nil
}

func openOnly(findings []model.Finding) []model.Finding {
	return slices.DeleteFunc(slices.Clone(findings), func(f model.Finding) bool { return f.Accepted != "" })
}

// about says what was scanned and how much was found there, and whether that is
// anything at all.
func about(s *model.Scan) (note string, some bool) {
	count := map[model.NodeType]int{}
	for _, n := range s.Nodes {
		// With Docker the machine is only where the containers are.
		if !model.Bool(n.Properties, model.PropStub) && !(s.Source.Kind == model.SourceDocker && n.Type == model.NodeMachine) {
			count[n.Type]++
		}
	}
	var parts []string
	for _, c := range []struct {
		t    model.NodeType
		noun string
	}{
		{model.NodeContainer, "container"}, {model.NodeWorkload, "workload"}, {model.NodeMachine, "machine"},
		{model.NodeFunction, "function"}, {model.NodeCluster, "cluster"}, {model.NodeBucket, "bucket"},
		{model.NodeDatabase, "database"}, {model.NodeImage, "image"}, {model.NodeCVE, "CVE"},
	} {
		if n := count[c.t]; n > 0 {
			parts = append(parts, plural(n, c.noun))
		}
	}
	for _, c := range []struct {
		t         model.NodeType
		one, many string
	}{{model.NodeIdentity, "identity", "identities"}, {model.NodeRepository, "repository", "repositories"}} {
		if n := count[c.t]; n == 1 {
			parts = append(parts, "1 "+c.one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, c.many))
		}
	}
	found := "nothing"
	if len(parts) > 0 {
		found = strings.Join(parts, ", ")
	}
	return fmt.Sprintf("%s (%s): %s", s.Source.Label, s.Source.Key(), found), len(count) > 0
}
