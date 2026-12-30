// Command kestrel finds containers that are both reachable and dangerous, and
// reports what starts inside them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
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

const usage = `Kestrel finds containers that are both reachable and dangerous.

Usage:
  kestrel scan   [flags]   look at the running containers and judge them
  kestrel watch  [flags]   report programs starting in containers (Linux, root)
  kestrel serve  [flags]   show the last scan and the alerts in a browser
  kestrel --version

Run "kestrel <command> -h" for the flags of a command.
`

type app struct {
	stdout, stderr io.Writer
	getenv         func(string) string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Once shutting down, a second Ctrl-C ends the program at once.
	context.AfterFunc(ctx, stop)
	a := app{stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv}
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (a app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return exitError
	}
	var command func(context.Context, []string) (int, error)
	switch args[0] {
	case "scan":
		command = a.scan
	case "watch":
		command = a.watch
	case "serve":
		command = a.serve
	case "--version", "-version", "version":
		fmt.Fprintf(a.stdout, "kestrel %s (%s, %s)\n", version, commit, date)
		return exitOK
	case "--help", "-help", "-h", "help":
		fmt.Fprint(a.stdout, usage)
		return exitOK
	default:
		// Not echoed: a misplaced argument may be a webhook URL.
		fmt.Fprintf(a.stderr, "kestrel: unknown command\n\n%s", usage)
		return exitError
	}
	code, err := command(ctx, args[1:])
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
