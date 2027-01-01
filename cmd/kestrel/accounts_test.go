package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// `token create` needs the id of a source, and somebody who has only run a scan
// has to be able to find it. What the help and the hub's manual say is held
// against what a scan prints.
func TestTokenHelpSaysWhereTheSourceIs(t *testing.T) {
	scan := kestrel(t, nil, scanArgs(t, fakeDocker(t, container(true)))...)
	printed := regexp.MustCompile(`\((docker:[^()\s]+)\)`).FindStringSubmatch(scan.stdout)
	if printed == nil {
		t.Fatalf("a scan does not print its source in brackets:\n%s", scan.stdout)
	}
	// What it prints is what a token takes.
	db := filepath.Join(t.TempDir(), "hub.db")
	if got := kestrel(t, nil, "token", "create", "--source", printed[1], "--db", db); got.code != exitOK {
		t.Errorf("the printed source is refused: %s", got.stderr)
	}

	const form = "in brackets"
	got := kestrel(t, nil, "token", "create", "-h")
	if !strings.Contains(got.stdout+got.stderr, form) {
		t.Errorf("the help does not say where a scan prints the source:\n%s", got.stderr)
	}
	manual, err := os.ReadFile("../../docs/hub.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(manual)), " ")
	for _, want := range []string{form, "(docker:"} {
		if !strings.Contains(text, want) {
			t.Errorf("docs/hub.md does not say %q", want)
		}
	}
	for _, not := range []string{"HOST_ID", "Source: kind:id"} {
		if strings.Contains(text, not) {
			t.Errorf("docs/hub.md still says %q", not)
		}
	}
}
