package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

// forget drops the scans of a source and judges what is left. Without it, an
// account that was closed keeps its findings and makes every result old.
func (a app) forget(ctx context.Context, args []string) (int, error) {
	fs := a.flags("forget KIND:ID")
	db := fs.String("db", defaultDB, "database file")
	workspace := fs.String("workspace", graph.DefaultWorkspace, workspaceHelp)
	rulesFile := fs.String("rules", "", rulesHelp)
	if len(args) > 0 && isHelp(args[0]) {
		return exitOK, parse(fs, args)
	}
	var source model.Source
	ok := false
	if len(args) > 0 {
		source, ok = model.ParseSourceKey(args[0])
	}
	if !ok {
		// Not echoed: a misplaced argument may be a webhook URL.
		return 0, fmt.Errorf("say which source first, as kind:id, with a kind of %s; kestrel findings --format json names them", strings.Join(model.SourceKinds, ", "))
	}
	if err := parse(fs, args[1:]); err != nil {
		return 0, err
	}
	set, err := loadRules(*rulesFile, "forget", judges, judgingRules)
	if err != nil {
		return 0, err
	}
	store, err := openExisting(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	gone, err := store.ForgetSource(ctx, *workspace, source.Key())
	if err != nil {
		return 0, err
	}
	if !gone {
		return 0, errors.New("there is no scan of that source in this workspace")
	}
	_, result, err := judgeAgain(ctx, store, *workspace, set)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stdout, "Forgot %s. %s left, %s open.\n", clean(source.Key()), plural(len(result.Sources), "source"), plural(len(result.Open()), "finding"))
	return exitOK, nil
}
