package gcp

import (
	"slices"
	"testing"
)

func TestOpenToAnywhere(t *testing.T) {
	allow := func(name string, priority int, sources []string, protocol string, ports ...string) firewall {
		return firewall{Name: name, Priority: &priority, SourceRanges: sources, Allowed: []firewallMatch{{Protocol: protocol, Ports: ports}}}
	}
	deny := func(name string, priority int, sources []string, protocol string, ports ...string) firewall {
		f := allow(name, priority, sources, protocol, ports...)
		f.Allowed, f.Denied = nil, f.Allowed
		return f
	}
	any4, any6 := []string{"0.0.0.0/0"}, []string{"::/0"}
	tagged := func(f firewall, tags ...string) firewall { f.TargetTags = tags; return f }
	forAccount := func(f firewall, a string) firewall { f.TargetServiceAccounts = []string{a}; return f }
	for name, test := range map[string]struct {
		rules []firewall
		v6    bool
		want  []string
	}{
		"nothing is let in without a rule":     {nil, false, []string{}},
		"a port":                               {[]firewall{allow("a", 1000, any4, "tcp", "22")}, false, []string{"tcp/22"}},
		"a range and a protocol number":        {[]firewall{allow("a", 1000, any4, "6", "8000-9000", "8500")}, false, []string{"tcp/8000-9000"}},
		"no ports means all":                   {[]firewall{allow("a", 1000, any4, "udp")}, false, []string{"udp/0-65535"}},
		"all protocols":                        {[]firewall{allow("a", 1000, any4, "all")}, false, []string{"all"}},
		"ping is not a way in":                 {[]firewall{allow("a", 1000, any4, "icmp")}, false, []string{}},
		"a private source":                     {[]firewall{allow("a", 1000, []string{"10.0.0.0/8"}, "tcp", "22")}, false, []string{}},
		"half the internet is not any address": {[]firewall{allow("a", 1000, []string{"0.0.0.0/1"}, "tcp", "22")}, false, []string{}},
		"a deny before":                        {[]firewall{allow("a", 1000, any4, "tcp", "20-25"), deny("d", 900, any4, "tcp", "22")}, false, []string{"tcp/20-21", "tcp/23-25"}},
		"a deny at the same priority":          {[]firewall{allow("a", 1000, any4, "tcp", "22"), deny("d", 1000, any4, "tcp")}, false, []string{}},
		"a deny after":                         {[]firewall{allow("a", 900, any4, "tcp", "22"), deny("d", 1000, any4, "all")}, false, []string{"tcp/22"}},
		"a deny of everything before":          {[]firewall{allow("a", 1000, any4, "tcp", "22"), deny("d", 1, any4, "all")}, false, []string{}},
		"a deny for some sources only":         {[]firewall{allow("a", 1000, any4, "tcp", "22"), deny("d", 1, []string{"198.51.100.0/24"}, "tcp", "22")}, false, []string{"tcp/22"}},
		"a deny of another protocol":           {[]firewall{allow("a", 1000, any4, "tcp", "22"), deny("d", 1, any4, "udp")}, false, []string{"tcp/22"}},
		"an unreadable deny denies nothing":    {[]firewall{allow("a", 1000, any4, "tcp", "22"), deny("d", 1, any4, "tcp", "x")}, false, []string{"tcp/22"}},
		"an unreadable allow allows all":       {[]firewall{allow("a", 1000, any4, "tcp", "x")}, false, []string{"tcp/0-65535"}},
		"a disabled rule":                      {[]firewall{{Name: "a", Disabled: true, SourceRanges: any4, Allowed: []firewallMatch{{Protocol: "tcp"}}}}, false, []string{}},
		"an egress rule":                       {[]firewall{{Name: "a", Direction: "EGRESS", SourceRanges: any4, Allowed: []firewallMatch{{Protocol: "tcp"}}}}, false, []string{}},
		"a rule for another tag":               {[]firewall{tagged(allow("a", 1000, any4, "tcp", "22"), "db")}, false, []string{}},
		"a rule for its tag":                   {[]firewall{tagged(allow("a", 1000, any4, "tcp", "22"), "db", "web")}, false, []string{"tcp/22"}},
		"a rule for its account":               {[]firewall{forAccount(allow("a", 1000, any4, "tcp", "22"), "me@x")}, false, []string{"tcp/22"}},
		"a rule for another account":           {[]firewall{forAccount(allow("a", 1000, any4, "tcp", "22"), "other@x")}, false, []string{}},
		"IPv6 is its own":                      {[]firewall{allow("a", 1000, any4, "tcp", "22"), allow("b", 1000, any6, "tcp", "443")}, true, []string{"tcp/443"}},
		"no source at all is any IPv4":         {[]firewall{{Name: "a", Allowed: []firewallMatch{{Protocol: "tcp", Ports: []string{"22"}}}}}, false, []string{"tcp/22"}},
		"sources by tag are not anyone":        {[]firewall{{Name: "a", SourceTags: []string{"web"}, Allowed: []firewallMatch{{Protocol: "tcp"}}}}, false, []string{}},
	} {
		open, _, _ := openToAnywhere(test.rules, []string{"web"}, []string{"me@x"}, test.v6)
		if got := open.list(); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

func TestScopes(t *testing.T) {
	for _, test := range []struct {
		scope, permission string
		want              bool
	}{
		{"devstorage.read_only", "storage.objects.get", true},
		{"devstorage.read_only", "storage.objects.create", false},
		{"devstorage.read_only", "storage.buckets.setIamPolicy", false},
		{"devstorage.read_write", "storage.objects.create", true},
		{"logging.write", "storage.objects.get", false},
		{"cloud-platform.read-only", "bigquery.tables.getData", true},
		{"cloud-platform.read-only", "secretmanager.versions.access", false},
		{"compute", "iam.serviceAccounts.actAs", false},
		{"bigquery", "bigquery.tables.getData", true},
	} {
		if got := scopeAllows([]string{test.scope}, test.permission); got != test.want {
			t.Errorf("%s %s: %v", test.scope, test.permission, got)
		}
	}
}
