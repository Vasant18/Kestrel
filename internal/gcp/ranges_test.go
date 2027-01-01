package gcp

// Address ranges that add up to every address.

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestRangesThatAddUp(t *testing.T) {
	rule := func(name string, priority int, deny bool, ports []string, sources ...string) firewall {
		f := firewall{Name: name, Priority: &priority, SourceRanges: sources}
		match := []firewallMatch{{Protocol: "tcp", Ports: ports}}
		if deny {
			f.Denied = match
		} else {
			f.Allowed = match
		}
		return f
	}
	ssh := []string{"22"}
	low, high := "0.0.0.0/1", "128.0.0.0/1"
	for name, test := range map[string]struct {
		rules []firewall
		v6    bool
		want  []string
	}{
		"two halves in one rule":          {[]firewall{rule("a", 1000, false, ssh, low, high)}, false, []string{"tcp/22"}},
		"two halves in two rules":         {[]firewall{rule("a", 1000, false, ssh, low), rule("b", 900, false, ssh, high)}, false, []string{"tcp/22"}},
		"only where the rules overlap":    {[]firewall{rule("a", 1000, false, []string{"20-30"}, low), rule("b", 900, false, []string{"25-40"}, high)}, false, []string{"tcp/25-30"}},
		"IPv6 halves":                     {[]firewall{rule("a", 1000, false, ssh, "::/1", "8000::/1")}, true, []string{"tcp/22"}},
		"a gap of one address":            {[]firewall{rule("a", 1000, false, ssh, low, "128.0.0.1/32", "128.0.0.2/31", "128.0.0.4/30", "129.0.0.0/8")}, false, []string{}},
		"many pieces":                     {[]firewall{rule("a", 1000, false, ssh, low, "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/4", "240.0.0.0/4", "10.0.0.1")}, false, []string{"tcp/22"}},
		"a deny of both halves":           {[]firewall{rule("a", 1000, false, ssh, "0.0.0.0/0"), rule("d", 1, true, ssh, low), rule("e", 2, true, ssh, high)}, false, []string{}},
		"a deny of one half":              {[]firewall{rule("a", 1000, false, ssh, "0.0.0.0/0"), rule("d", 1, true, ssh, low)}, false, []string{"tcp/22"}},
		"a deny in halves between allows": {[]firewall{rule("a", 100, false, ssh, low), rule("d", 200, true, ssh, low, high), rule("b", 300, false, ssh, high)}, false, []string{}},
		"text that is no range":           {[]firewall{rule("a", 1000, false, ssh, low, "128.0.0.0/x", "")}, false, []string{}},
	} {
		open, _, ok := openToAnywhere(test.rules, nil, nil, test.v6)
		if got := open.list(); !slices.Equal(got, test.want) || !ok {
			t.Errorf("%s: %q %v, want %q", name, got, ok, test.want)
		}
	}
}

// Rules that are more than can be worked out give no answer, and nothing is
// then said about what they let in.
func TestRangesWorkLimit(t *testing.T) {
	old := maxWork
	maxWork = 1
	defer func() { maxWork = old }()
	f := NewFake(t)
	g := scanFake(t, f)
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: nil, model.PropOpenPorts: nil})
	if !warned(g.Warnings, "too many to work out") || g.Complete {
		t.Errorf("warnings %q", g.Warnings)
	}
}

// Many rules and ranges take a bounded time. The limit here is far above what it
// takes, for a slow or busy machine.
func TestRangesOfManyRules(t *testing.T) {
	var rules []firewall
	for i := range 3000 {
		var sources []string
		for k := range 40 {
			sources = append(sources, "10."+strconv.Itoa(i%250)+"."+strconv.Itoa(k*3)+".0/24")
		}
		sources = append(sources, "0.0.0.0/1", "128.0.0.0/1")
		rules = append(rules, firewall{Name: strconv.Itoa(i), SourceRanges: sources,
			Allowed: []firewallMatch{{Protocol: "tcp", Ports: []string{strconv.Itoa(i*2 + 1)}}}})
	}
	start := time.Now()
	openToAnywhere(rules, nil, nil, false)
	if spent := time.Since(start); spent > time.Minute {
		t.Errorf("took %s", spent)
	}
}

func TestCloudSQLAndGKERanges(t *testing.T) {
	f := NewFake(t)
	f.Set("GET sqladmin.googleapis.com/v1/projects/demo-project/instances", 200,
		items(`{"name":"orders","databaseVersion":"MYSQL_8_0","ipAddresses":[{"type":"PRIMARY","ipAddress":"198.51.100.30"}],"settings":{"ipConfiguration":{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/1"},{"value":"128.0.0.0/1"}]}}}`))
	f.Set("GET container.googleapis.com/v1/projects/demo-project/locations/-/clusters", 200,
		`{"clusters":[{"name":"prod","location":"us-central1","masterAuthorizedNetworksConfig":{"enabled":true,"cidrBlocks":[{"cidrBlock":"128.0.0.0/1"},{"cidrBlock":"0.0.0.0/1"}]}}]}`)
	g := scanFake(t, f)
	g.has("database:gcp://sqladmin.googleapis.com/projects/demo-project/instances/orders", map[string]any{model.PropExposed: true})
	g.has("cluster:gcp://container.googleapis.com/projects/demo-project/locations/us-central1/clusters/prod", map[string]any{model.PropExposed: true})
}
