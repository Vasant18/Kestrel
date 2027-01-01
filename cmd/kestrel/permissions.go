package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

func providerNames() string {
	names := make([]string, len(providers))
	for i, p := range providers {
		names[i] = p.name
	}
	return strings.Join(names, ", ")
}

// permissions signs in to nothing. The role goes to standard output alone, so
// that it can be piped into the provider's own tool.
func (a app) permissions(_ context.Context, args []string) (int, error) {
	i := -1
	if len(args) > 0 {
		i = slices.IndexFunc(providers, func(p provider) bool { return p.name == args[0] })
	}
	if i < 0 {
		return 0, errors.New("say for which provider: kestrel permissions " + strings.ReplaceAll(providerNames(), ", ", "|"))
	}
	p := providers[i]
	fs := a.flags("permissions " + p.name)
	table := fs.Bool("list", false, "list every read that is sent and what it is for, instead of the role")
	if err := parse(fs, args[1:]); err != nil {
		return 0, err
	}
	if !*table {
		_, err := fmt.Fprintln(a.stdout, strings.TrimRight(p.role(), "\n"))
		return exitOK, err
	}
	var b strings.Builder
	for _, r := range p.permissions() {
		use := r.use
		if r.optional != "" {
			use += " (only with " + r.optional + ")"
		}
		fmt.Fprintf(&b, "%s\n    needs %s\n    for   %s\n", r.operation, r.permission, use)
	}
	_, err := fmt.Fprint(a.stdout, b.String())
	return exitOK, err
}
