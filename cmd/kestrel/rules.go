package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

func (a app) rules(_ context.Context, args []string) (int, error) {
	fs := a.flags("rules")
	check := fs.String("check", "", "rules file to check; nothing is listed")
	file := fs.String("rules", "", rulesHelp)
	format := fs.String("format", "table", "output: table or json")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if err := checkFormat(*format, "table", "json"); err != nil {
		return 0, err
	}
	if *check != "" && *file != "" {
		return 0, errors.New("give either --check or --rules")
	}
	if *check != "" {
		set, err := rules.Load(*check)
		if err != nil {
			return 0, err
		}
		_, err = fmt.Fprintf(a.stdout, "no mistakes found; the file puts %s in force\n", plural(len(set.All()), "rule"))
		return exitOK, err
	}
	set, err := rules.Load(*file)
	if err != nil {
		return 0, err
	}
	all := set.All()
	if *format == "json" {
		enc := json.NewEncoder(a.stdout)
		enc.SetIndent("", "  ")
		return exitOK, enc.Encode(all)
	}
	var b strings.Builder
	for _, r := range all {
		fmt.Fprintf(&b, "%-20s %-8s %-8s %-11s %s\n", clean(r.ID), r.Kind, r.Severity, clean(r.Provider), clean(r.Title))
	}
	fmt.Fprintf(&b, "%s\n", plural(len(all), "rule"))
	_, err = fmt.Fprint(a.stdout, b.String())
	return exitOK, err
}

func clean(s string) string { return sanitize.Text(s, 200) }
