package aws

import (
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// The coverage page lists what is asked for and what is judged, so it has to
// follow the table of operations and the rules.
func TestCoveragePageFollowsTheCode(t *testing.T) {
	data, err := os.ReadFile("../../docs/coverage/aws.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, p := range Permissions() {
		name, _, _ := strings.Cut(p.Operation, ":")
		if !strings.Contains(page, "| "+name+" | "+p.For) || !strings.Contains(page, "`"+p.Permission+"`") {
			t.Errorf("no row for %s: %s, %s", name, p.For, p.Permission)
		}
	}
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	listed := 0
	for _, r := range set.Posture {
		if r.Provider != model.SourceAWS {
			continue
		}
		listed++
		if !strings.Contains(page, "| "+r.ID+" | "+r.Severity+" | "+r.Title+" |") {
			t.Errorf("no row for %s %s %q", r.ID, r.Severity, r.Title)
		}
	}
	if got := strings.Count(page, "\n| AWS-"); got != listed {
		t.Errorf("the page lists %d rules and there are %d", got, listed)
	}
}
