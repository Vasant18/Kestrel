// Command kestrel finds what is both reachable and dangerous in containers,
// clusters and clouds, and reports what happens in them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/Vasant18/Kestrel/internal/sanitize"
)

// Set by the linker.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const (
	exitOK         = 0
	exitFindings   = 1
	exitError      = 2
	exitIncomplete = 3
)

type command struct {
	name, args, what string
	run              func(app, context.Context, []string) (int, error)
}

var commands = []command{
	{"scan", "[SOURCE] [flags]", "look at a source and judge everything scanned so far", app.scan},
	{"findings", "[flags]", "show the findings of the last scan again", app.findings},
	{"forget", "KIND:ID [flags]", "drop the scans of a source that is gone", app.forget},
	{"report", "[flags]", "say how a compliance framework is doing", app.report},
	{"watch", "[SOURCE] [flags]", "report what containers do (Linux, root), or what an audit log says", app.watch},
	{"serve", "[flags]", "show the findings in a browser, or run a hub others send to", app.serve},
	{"user", "ACTION [flags]", "manage who can sign in to a hub", app.user},
	{"token", "ACTION [flags]", "manage which source may send to a hub", app.token},
	{"permissions", "PROVIDER [flags]", "print the smallest role a scan needs", app.permissions},
	{"admission", "[flags]", "judge pods before a cluster creates them", app.admission},
	{"rules", "[flags]", "list the rules, or check a file of them", app.rules},
}

func usage() string {
	var b strings.Builder
	b.WriteString("Kestrel finds what is both reachable and dangerous in containers, clusters and clouds.\n\nUsage:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  kestrel %-31s %s\n", c.name+" "+c.args, c.what)
	}
	b.WriteString("  kestrel --version\n\nSources of scan (the first when none is named):\n")
	for _, s := range sources {
		fmt.Fprintf(&b, "  %-12s %s\n", strings.TrimSpace(s.name+" "+s.operand), s.what)
	}
	fmt.Fprintf(&b, "\nSources of watch: this machine when none is named, or one of %s.\n", providerNames())
	b.WriteString("\nRun \"kestrel <command> -h\" for the flags of a command.\n")
	return b.String()
}

type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string

	// For tests: where the home directory and the providers are, and what runs
	// their command line tools. Empty is the real one.
	home, endpoint string
	exec           func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Once shutting down, a second Ctrl-C ends the program at once.
	context.AfterFunc(ctx, stop)
	a := app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv}
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (a app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage())
		return exitError
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(a.stdout, "kestrel %s (%s, %s)\n", version, commit, date)
		return exitOK
	case "--help", "-help", "-h", "help":
		fmt.Fprint(a.stdout, usage())
		return exitOK
	}
	i := slices.IndexFunc(commands, func(c command) bool { return c.name == args[0] })
	if i < 0 {
		// Not echoed: a misplaced argument may be a webhook URL.
		fmt.Fprintf(a.stderr, "kestrel: unknown command\n\n%s", usage())
		return exitError
	}
	code, err := commands[i].run(a, ctx, args[1:])
	var bad badFlags
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &bad):
		// The flag package has already said what is wrong.
		return exitError
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(a.stderr, "kestrel: interrupted")
		return exitError
	case err != nil:
		a.complain(err)
		return exitError
	}
	return code
}

func (a app) complain(err error) {
	fmt.Fprintf(a.stderr, "kestrel: %s\n", sanitize.Text(err.Error(), 1000))
}

type badFlags struct{ error }

func (b badFlags) Unwrap() error { return b.error }

func (a app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("kestrel "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return badFlags{err}
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected argument; a flag that is off is written --name=false")
	}
	return nil
}
