package azure

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func r(name, access string, priority int, protocol, source, destination string, ports ...string) securityRule {
	var x securityRule
	p := &x.Properties
	x.Name, p.Access, p.Direction, p.Priority, p.Protocol = name, access, "Inbound", priority, protocol
	p.SourceAddressPrefix, p.DestinationAddressPrefix, p.SourcePortRange = source, destination, "*"
	p.DestinationPortRanges = ports
	return x
}

func TestInbound(t *testing.T) {
	host := target{addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.4/32")}, groups: []string{"/asg/web"}}
	deny := r("all", "Deny", 65500, "*", "*", "*", "*")
	toGroup := r("g", "Allow", 100, "Tcp", "Internet", "", "8443")
	toGroup.Properties.DestinationGroups = []ref{{ID: "/ASG/web"}}
	fromSomePorts := r("d", "Deny", 100, "Tcp", "*", "*", "22")
	fromSomePorts.Properties.SourcePortRange = "1024-65535"
	cases := []struct {
		name  string
		rules []securityRule
		to    target
		want  []string
	}{
		{"nothing is closed", nil, host, []string{}},
		{"an allow from anywhere", []securityRule{r("a", "Allow", 100, "Tcp", "*", "*", "22", "80-90"), deny}, host, []string{"tcp/22", "tcp/80-90"}},
		{"the lower number decides", []securityRule{r("a", "Allow", 200, "Tcp", "Internet", "*", "20-30"), r("d", "Deny", 100, "Tcp", "*", "*", "22")}, host, []string{"tcp/20-21", "tcp/23-30"}},
		{"a later deny changes nothing", []securityRule{r("a", "Allow", 100, "Tcp", "0.0.0.0/0", "*", "22"), r("d", "Deny", 200, "Tcp", "*", "*", "22")}, host, []string{"tcp/22"}},
		{"a source that is not the internet", []securityRule{r("a", "Allow", 100, "Tcp", "203.0.113.0/24", "*", "22"), r("b", "Allow", 110, "Tcp", "VirtualNetwork", "*", "23")}, host, []string{}},
		{"a deny of some callers closes nothing", []securityRule{r("d", "Deny", 100, "Tcp", "203.0.113.0/24", "*", "22"), r("a", "Allow", 200, "Tcp", "*", "*", "22")}, host, []string{"tcp/22"}},
		{"a deny of some source ports closes nothing", []securityRule{fromSomePorts, r("a", "Allow", 200, "Tcp", "*", "*", "22")}, host, []string{"tcp/22"}},
		{"another destination", []securityRule{r("a", "Allow", 100, "Tcp", "*", "10.0.0.5", "22")}, host, []string{}},
		{"a destination range", []securityRule{r("a", "Allow", 100, "Tcp", "*", "10.0.0.0/24", "22")}, host, []string{"tcp/22"}},
		{"a deny of part of a subnet", []securityRule{r("d", "Deny", 100, "Tcp", "*", "10.0.0.4", "22"), r("a", "Allow", 200, "Tcp", "*", "*", "22")},
			target{addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}, []string{"tcp/22"}},
		{"an application security group", []securityRule{toGroup}, host, []string{"tcp/8443"}},
		{"every port", []securityRule{r("a", "Allow", 100, "*", "Internet", "*", "*")}, host, []string{"all"}},
		{"ICMP has no ports", []securityRule{r("a", "Allow", 100, "Icmp", "*", "*", "*")}, host, []string{}},
		{"a port that can not be read is open", []securityRule{r("a", "Allow", 100, "Tcp", "*", "*", "ssh")}, host, []string{"tcp/0-65535"}},
		{"UDP alone", []securityRule{r("a", "Allow", 100, "Udp", "0.0.0.0/0", "*", "53")}, host, []string{"udp/53"}},
		{"IPv6 does not reach an IPv4 address", []securityRule{r("a", "Allow", 100, "Udp", "::/0", "*", "53")}, host, []string{}},
		{"an IPv6 deny closes no IPv4 port", []securityRule{r("d", "Deny", 100, "*", "::/0", "*", "*"), r("a", "Allow", 200, "Tcp", "Internet", "*", "22")}, host, []string{"tcp/22"}},
		{"nor for a group judged by itself", []securityRule{r("d", "Deny", 100, "*", "::/0", "*", "*"), r("a", "Allow", 200, "Tcp", "Internet", "*", "22")}, target{any: true}, []string{"tcp/22"}},
		{"a deny of half the addresses closes nothing", []securityRule{r("d", "Deny", 100, "*", "0.0.0.0/1", "*", "*"), r("a", "Allow", 200, "Tcp", "*", "*", "22")}, host, []string{"tcp/22"}},
	}
	for _, c := range cases {
		if got := inbound(c.rules, c.to).list(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// Outbound rules are not about this.
	out := r("a", "Allow", 100, "Tcp", "*", "*", "22")
	out.Properties.Direction = "Outbound"
	if !inbound([]securityRule{out}, host).empty() {
		t.Error("an outbound rule let something in")
	}
}

// Both groups have to allow, and without any the kind of the address decides.
func TestLetIn(t *testing.T) {
	s := &scan{net: network{nsgs: map[string]nsgProps{
		"subnet": {SecurityRules: []securityRule{r("a", "Allow", 100, "Tcp", "*", "*", "22", "443")}},
		"nic":    {SecurityRules: []securityRule{r("a", "Allow", 100, "Tcp", "*", "*", "443", "3389")}},
	}}}
	for _, c := range []struct {
		name  string
		nsgs  []string
		basic bool
		want  []string
		known bool
	}{
		{"both", []string{"subnet", "nic"}, false, []string{"tcp/443"}, true},
		{"one", []string{"nic"}, false, []string{"tcp/443", "tcp/3389"}, true},
		{"none, standard", nil, false, []string{}, true},
		{"none, basic", nil, true, []string{"all"}, true},
		{"one was not read", []string{"subnet", "gone"}, false, []string{}, false},
	} {
		got, known := s.letIn(c.nsgs, target{}, c.basic)
		if !slices.Equal(got.list(), c.want) || known != c.known {
			t.Errorf("%s: %q %v, want %q %v", c.name, got.list(), known, c.want, c.known)
		}
	}
}

func TestGate(t *testing.T) {
	public := &clouds[0]
	gate := public.gate("127.0.0.1:41000")
	const sub = "https://management.azure.com/subscriptions/x"
	list := "Microsoft.Compute/virtualMachines/list"
	for _, c := range []struct {
		op, method, url string
		allowed         bool
	}{
		{list, "GET", sub + "/providers/Microsoft.Compute/virtualMachines?api-version=1", true},
		{list, "GET", sub + "/PROVIDERS/microsoft.compute/virtualmachines", true},
		{list, "POST", sub + "/providers/Microsoft.Compute/virtualMachines", false},
		{list, "DELETE", sub + "/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", "http://management.azure.com/subscriptions/x/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", "https://evil.example.com/subscriptions/x/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", "https://management.azure.com.example.com/subscriptions/x/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", "https://management.usgovcloudapi.net/subscriptions/x/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", "https://user@management.azure.com/subscriptions/x/providers/Microsoft.Compute/virtualMachines", false},
		{list, "GET", sub + "/providers/Microsoft.Compute/virtualMachines/vm1", false},
		{list, "GET", sub + "/providers/Microsoft.Storage/storageAccounts", false},
		{"Microsoft.Storage/storageAccounts/listKeys", "GET", sub, false},
		{opSubscription, "GET", sub, true},
		{opSubscription, "GET", sub + "/resourceGroups/a", false},
		{"Microsoft.KeyVault/vaults/get", "GET", sub + "/resourceGroups/a/providers/Microsoft.KeyVault/vaults/v", true},
		{"Microsoft.KeyVault/vaults/get", "GET", sub + "/resourceGroups/a/providers/Microsoft.KeyVault/vaults/v/secrets/s", false},
		{"Microsoft.KeyVault/vaults/get", "GET", sub + "/resourceGroups/../providers/Microsoft.KeyVault/vaults/v", false},
		{"Microsoft.KeyVault/vaults/get", "GET", sub + "/resourceGroups/%2e%2e/providers/Microsoft.KeyVault/vaults/v", false},
		{"Microsoft.KeyVault/vaults/get", "GET", sub + "/resourceGroups/a%2Fb/providers/Microsoft.KeyVault/vaults/v", false},
		{"Microsoft.Web/sites/config/web/get", "GET", sub + "/resourceGroups/a/providers/Microsoft.Web/sites/s/config/web", true},
		{"Microsoft.Web/sites/config/web/get", "GET", sub + "/resourceGroups/a/providers/Microsoft.Web/sites/s/config/appsettings/list", false},
		{opSignIn, "POST", "https://login.microsoftonline.com/t/oauth2/v2.0/token", true},
		{opSignIn, "GET", "https://login.microsoftonline.com/t/oauth2/v2.0/token", false},
		{opSignIn, "POST", "https://management.azure.com/t/oauth2/v2.0/token", false},
		{opSampleBlob, "GET", "https://account1.blob.core.windows.net/c/a/b.csv", true},
		{opSampleBlob, "PUT", "https://account1.blob.core.windows.net/c/a", false},
		{opSampleBlob, "GET", "https://account1.blob.core.windows.net.example.com/c/a", false},
		{opSampleBlob, "GET", "https://a.b.blob.core.windows.net/c/a", false},
		{opSampleBlob, "GET", "https://account1.blob.core.windows.net/c/../a", false},
		{opSampleBlobs, "GET", "https://account1.blob.core.windows.net/c", true},
		{opSampleBlobs, "GET", "https://account1.blob.core.windows.net/c/a", false},
		{opIdentity, "GET", "http://169.254.169.254/metadata/identity/oauth2/token", true},
		{opIdentity, "GET", "http://169.254.169.254/metadata/instance", false},
		{opIdentity, "GET", "http://192.0.2.1/metadata/identity/oauth2/token", false},
		{opAppIdentity, "GET", "http://127.0.0.1:41000/msi/token", true},
		{opAppIdentity, "GET", "http://127.0.0.1:41001/msi/token", false},
	} {
		req, err := http.NewRequest(c.method, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := gate(c.op, req); (err == nil) != c.allowed {
			t.Errorf("%s %s %s: %v", c.op, c.method, c.url, err)
		}
	}
}

// Everything on the list is a read, and nothing that gives out a key or a
// secret is on it.
func TestOnlyReads(t *testing.T) {
	for name, op := range operations {
		if op.host == hostLogin || op.host == hostInstance || op.host == hostIdentity {
			if op.permission != "" {
				t.Errorf("%s: signing in needs no permission", name)
			}
			continue
		}
		if !strings.HasSuffix(op.permission, "/read") {
			t.Errorf("%s: %q is not a read", name, op.permission)
		}
		for _, word := range []string{"listkeys", "listsecrets", "listcredential", "/secrets", "appsettings", "connectionstrings"} {
			if strings.Contains(strings.ToLower(name+" "+op.permission+" "+op.path), word) {
				t.Errorf("%s asks for %s", name, word)
			}
		}
		if op.data != (name == opSampleBlob) || op.data && op.optional == "" {
			t.Errorf("%s: only sampling reads data, and only when asked", name)
		}
	}
	role := Role()
	for _, p := range Permissions() {
		if p.Optional == "" && !strings.Contains(role, `"`+p.Permission+`"`) {
			t.Errorf("the role lacks %s", p.Permission)
		}
		if p.Permission == "" || p.For == "" {
			t.Errorf("%+v is not complete", p)
		}
	}
	for _, not := range []string{"/write", "/delete", "/action", "*", "blobs/read"} {
		if strings.Contains(role, not) {
			t.Errorf("the role holds %s", not)
		}
	}
}

func TestSmallReadings(t *testing.T) {
	list := func(entries ...restriction) []restriction { return entries }
	for _, c := range []struct {
		name     string
		list     []restriction
		fallback string
		open     bool
	}{
		{"no restriction", nil, "", true},
		{"allow all", list(restriction{"Any", "Allow", 1}), "", true},
		{"deny all first", list(restriction{"Any", "Deny", 500}, restriction{"Any", "Allow", 2147483647}), "", false},
		{"some allowed", list(restriction{"203.0.113.0/24", "Allow", 100}), "", false},
		{"some allowed, others too", list(restriction{"203.0.113.0/24", "Allow", 100}), "Allow", true},
		{"some denied", list(restriction{"203.0.113.0/24", "Deny", 100}), "", true},
		{"default deny", nil, "Deny", false},
	} {
		if got := restrictionsOpen(c.list, c.fallback); got != c.open {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	rule := func(from, to string) firewallRule {
		var f firewallRule
		f.Properties.Start, f.Properties.End = from, to
		return f
	}
	for _, c := range []struct {
		name            string
		rules           []firewallRule
		any, ofAnyAzure bool
	}{
		{"none", nil, false, false},
		{"everything", []firewallRule{rule("0.0.0.0", "255.255.255.255")}, true, false},
		{"two halves", []firewallRule{rule("128.0.0.0", "255.255.255.255"), rule("0.0.0.1", "127.255.255.255")}, true, false},
		{"one block twice", []firewallRule{rule("0.0.0.1", "63.255.255.255"), rule("0.0.0.1", "63.255.255.255")}, false, false},
		{"Azure's own", []firewallRule{rule("0.0.0.0", "0.0.0.0")}, false, true},
		{"one address", []firewallRule{rule("192.0.2.1", "192.0.2.1")}, false, false},
	} {
		if _, all, services := ranges(c.rules); all != c.any || services != c.ofAnyAzure {
			t.Errorf("%s: %v %v", c.name, all, services)
		}
	}
	yes, no := true, false
	for _, c := range []struct {
		access         string
		allowed, point *bool
		public, known  bool
	}{
		{"Blob", nil, &yes, true, true},
		{"Container", &yes, &yes, true, true},
		{"Blob", &no, &yes, false, true},
		{"None", nil, &yes, false, true},
		{"", nil, &yes, false, true},
		{"Blob", &yes, &no, false, true},
		{"Blob", &yes, nil, false, false},
	} {
		if public, known := publicContainer(c.access, c.allowed, c.point); public != c.public || known != c.known {
			t.Errorf("%+v: %v %v", c, public, known)
		}
	}
	if got := action("MICROSOFT.AUTHORIZATION/roleAssignments/write"); got != "microsoft.authorization:roleassignments/write" {
		t.Error(got)
	}
	if _, ok := subject(federatedProps{Issuer: "https://issuer.example.com", Subject: "repo:*"}); ok {
		t.Error("a subject with a wildcard was kept")
	}
	if s, ok := subject(federatedProps{Issuer: "https://issuer.example.com/", Subject: "system:serviceaccount:a:b"}); !ok || s != "issuer.example.com/ system:serviceaccount:a:b" {
		t.Error(s)
	}
}

func TestClouds(t *testing.T) {
	for _, c := range []struct {
		name, authority, want string
	}{
		{"", "", "AzureCloud"},
		{"azureusgovernment", "", "AzureUSGovernment"},
		{"AzureChinaCloud", "", "AzureChinaCloud"},
		{"", "https://login.microsoftonline.us/", "AzureUSGovernment"},
		{"", "https://login.partner.microsoftonline.cn", "AzureChinaCloud"},
		{"", "https://login.example.com/", ""},
		{"Other", "", ""},
	} {
		got, err := chooseCloud(c.name, c.authority)
		if (err != nil) != (c.want == "") || err == nil && got.name != c.want {
			t.Errorf("%q %q: %v %v", c.name, c.authority, got, err)
		}
	}
}

func TestCosmosTLS(t *testing.T) {
	for text, want := range map[string]float64{"Tls": 1.0, "Tls11": 1.1, "Tls12": 1.2, "x": 0, "Tl": 0, "tlsx": 0} {
		if got, ok := cosmosTLS(text); ok != (want != 0) || ok && got != want {
			t.Errorf("%q: %v %v", text, got, ok)
		}
	}
}

// The gate takes the default port for what it is.
func TestGateDefaultPort(t *testing.T) {
	gate := clouds[0].gate("")
	for url, allowed := range map[string]bool{
		"https://management.azure.com:443/subscriptions/x":  true,
		"https://management.azure.com:8443/subscriptions/x": false,
		"https://management.azure.com:80/subscriptions/x":   false,
	} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := gate(opSubscription, req); (err == nil) != allowed {
			t.Errorf("%s: %v", url, err)
		}
	}
}
