package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
)

const (
	userActions  = "say what to do: kestrel user add NAME, password NAME, role NAME, remove NAME or list"
	tokenActions = "say what to do: kestrel token create, revoke ID or list"
	maxPassword  = 4096
)

// action takes the action and the name it is about from the front of the
// arguments.
func action(args []string, named, plain []string, help string) (what, name string, rest []string, err error) {
	if len(args) == 0 {
		return "", "", nil, errors.New(help)
	}
	what, rest = args[0], args[1:]
	for _, a := range plain {
		if a == what {
			return what, "", rest, nil
		}
	}
	for _, a := range named {
		if a == what && len(rest) > 0 && isHelp(rest[0]) {
			return what, "", rest, nil
		}
		if a == what && len(rest) > 0 && rest[0] != "" && !strings.HasPrefix(rest[0], "-") {
			return what, rest[0], rest[1:], nil
		}
	}
	return "", "", nil, errors.New(help)
}

// accounts opens a hub that only manages users and tokens.
func accounts(db string) (*hub.Hub, func(), error) {
	store, err := graph.Open(db)
	if err != nil {
		return nil, nil, err
	}
	h, err := hub.New(hub.Options{Store: store})
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	return h, func() { h.Close(); store.Close() }, nil
}

func (a app) user(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprintln(a.stdout, userActions)
		return exitOK, nil
	}
	what, name, rest, err := action(args, []string{"add", "password", "role", "remove"}, []string{"list"}, userActions)
	if err != nil {
		return 0, err
	}
	fs := a.flags("user " + what)
	db := fs.String("db", defaultDB, "database file of the hub")
	var admin *bool
	var workspaces list
	if what == "add" || what == "role" {
		admin = fs.Bool("admin", false, "may read every workspace")
		fs.Var(&workspaces, "workspace", "workspace the user may read; may be repeated")
	}
	if err := parse(fs, rest); err != nil {
		return 0, err
	}
	var role hub.Role
	if admin != nil {
		role = hub.Role{Admin: *admin, Workspaces: workspaces}
		if role.Admin == (len(workspaces) > 0) {
			return 0, errors.New("give either --admin, or --workspace for each workspace the user may read")
		}
		if _, err := hub.ParseRole(role.String()); err != nil {
			return 0, err
		}
	}
	h, closeHub, err := accounts(*db)
	if err != nil {
		return 0, err
	}
	defer closeHub()
	switch what {
	case "list":
		users, err := h.Users(ctx)
		if err != nil {
			return 0, err
		}
		for _, u := range users {
			if _, err := fmt.Fprintf(a.stdout, "%-32s %s\n", clean(u.Name), clean(u.Role.String())); err != nil {
				return 0, err
			}
		}
		return exitOK, nil
	case "remove":
		err = h.RemoveUser(ctx, name)
	case "role":
		err = h.SetRole(ctx, name, role)
	default:
		var password string
		if password, err = a.newPassword(); err != nil {
			return 0, err
		}
		if what == "add" {
			err = h.AddUser(ctx, name, password, role)
		} else {
			err = h.SetPassword(ctx, name, password)
		}
	}
	if err != nil {
		return 0, err
	}
	fmt.Fprintln(a.stderr, "kestrel: done")
	return exitOK, nil
}

// newPassword asks twice on a terminal, without echo. From a pipe or a file it
// takes the first line. It is never a flag, which other users could see.
func (a app) newPassword() (string, error) {
	f, ok := a.stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		line, err := bufio.NewReader(io.LimitReader(a.stdin, maxPassword)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		password := strings.TrimRight(line, "\r\n")
		return password, hub.CheckPassword(password)
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(a.stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.stderr)
		if err != nil {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		return string(b), nil
	}
	password, err := ask("New password: ")
	if err != nil {
		return "", err
	}
	if err := hub.CheckPassword(password); err != nil {
		return "", err
	}
	again, err := ask("Again: ")
	if err != nil {
		return "", err
	}
	if again != password {
		return "", errors.New("the two passwords are not the same")
	}
	return password, nil
}

func (a app) token(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprintln(a.stdout, tokenActions)
		return exitOK, nil
	}
	what, id, rest, err := action(args, []string{"revoke"}, []string{"create", "list"}, tokenActions)
	if err != nil {
		return 0, err
	}
	fs := a.flags("token " + what)
	db := fs.String("db", defaultDB, "database file of the hub")
	var workspace, source *string
	var days *int
	if what == "create" {
		workspace = fs.String("workspace", graph.DefaultWorkspace, "workspace the token writes to")
		source = fs.String("source", "", "the one source it may write, as kind:id; kestrel scan prints it in brackets after the name of what it scanned")
		days = fs.Int("days", 0, "days until the token ends (default never)")
	}
	if err := parse(fs, rest); err != nil {
		return 0, err
	}
	if days != nil && (*days < 0 || *days > 3650) {
		return 0, errors.New("--days must be from 0 to 3650")
	}
	h, closeHub, err := accounts(*db)
	if err != nil {
		return 0, err
	}
	defer closeHub()
	switch what {
	case "create":
		var expires time.Time
		if *days > 0 {
			expires = time.Now().AddDate(0, 0, *days)
		}
		secret, t, err := h.CreateToken(ctx, *workspace, *source, expires)
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(a.stderr, "kestrel: token %s for %s in workspace %s; it is shown only this once\n", t.ID, clean(t.Source), clean(t.Workspace))
		_, err = fmt.Fprintln(a.stdout, secret)
		return exitOK, err
	case "revoke":
		if err := h.RevokeToken(ctx, id); err != nil {
			return 0, err
		}
		fmt.Fprintln(a.stderr, "kestrel: done")
		return exitOK, nil
	}
	tokens, err := h.Tokens(ctx)
	if err != nil {
		return 0, err
	}
	for _, t := range tokens {
		ends := "never ends"
		if !t.Expires.IsZero() {
			ends = "ends " + t.Expires.UTC().Format(time.DateOnly)
		}
		if _, err := fmt.Fprintf(a.stdout, "%s  %-24s %-40s %s\n", t.ID, clean(t.Workspace), clean(t.Source), ends); err != nil {
			return 0, err
		}
	}
	return exitOK, nil
}
