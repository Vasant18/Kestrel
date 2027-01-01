package aws

import (
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestPortSets(t *testing.T) {
	p := func(from, to int) *[2]int { return &[2]int{from, to} }
	set := func(protocol string, r *[2]int) portSet {
		if r == nil {
			return ports(protocol, nil, nil)
		}
		return ports(protocol, &r[0], &r[1])
	}
	tests := []struct {
		got  portSet
		want []string
	}{
		{set("-1", nil), []string{"all"}},
		{set("tcp", p(22, 22)), []string{"tcp/22"}},
		{set("6", p(8000, 9000)), []string{"tcp/8000-9000"}},
		{set("17", p(53, 53)), []string{"udp/53"}},
		{set("tcp", p(-1, -1)), []string{"tcp/0-65535"}},
		{set("icmp", p(-1, -1)), []string{}},
		{set("tcp", p(20, 22)).union(set("tcp", p(23, 25))), []string{"tcp/20-25"}},
		{set("-1", nil).intersect(set("tcp", p(443, 443))), []string{"tcp/443"}},
		{portSet{tcp: without(allPorts, []span{{22, 22}})}, []string{"tcp/0-21", "tcp/23-65535"}},
		{portSet{tcp: without([]span{{10, 20}}, []span{{0, 30}})}, []string{}},
	}
	for i, tt := range tests {
		if got := tt.got.list(); !slices.Equal(got, tt.want) {
			t.Errorf("case %d: %v, want %v", i, got, tt.want)
		}
	}
}

func TestPolicyStatements(t *testing.T) {
	read := func(text string) []rawStatement {
		list, ok := statements(text)
		if !ok {
			t.Fatalf("%s", text)
		}
		return list
	}
	deny := func(principal, condition string) string {
		return `{"Statement":[{"Effect":"Deny","Principal":` + principal + `,"Action":"s3:*","Condition":` + condition + `}]}`
	}
	for text, want := range map[string]bool{
		deny(`"*"`, `{"Bool":{"aws:SecureTransport":"false"}}`):                                             true,
		deny(`{"AWS":"*"}`, `{"Bool":{"aws:SecureTransport":false}}`):                                       true,
		deny(`"*"`, `{"Bool":{"aws:SecureTransport":"true"}}`):                                              false,
		deny(`{"AWS":"arn:aws:iam::111122223333:root"}`, `{"Bool":{"aws:SecureTransport":"false"}}`):        false,
		deny(`"*"`, `{"Bool":{"aws:SecureTransport":"false"},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`): false,
		`{"Statement":[]}`: false,
	} {
		if got, known := requiresTLS(read(text), []string{"s3:GetObject"}, []string{"arn:aws:s3:::b/k"}); got != want || !known {
			t.Errorf("%s: %v %v", text, got, known)
		}
	}
	for _, tt := range []struct {
		pattern, value string
		want           bool
	}{{"*", "a/b", true}, {"a*", "a/b", true}, {"a?b", "a/b", true}, {"a/*", "b/c", false}, {"a*c", "abcabc", true}, {"a", "ab", false}} {
		if glob(tt.pattern, tt.value) != tt.want {
			t.Errorf("glob(%q, %q)", tt.pattern, tt.value)
		}
	}
	allow := func(principal, action, condition string) string {
		return `{"Statement":{"Effect":"Allow","Principal":` + principal + `,"Action":"` + action + `"` + condition + `}}`
	}
	org := `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-x"}}`
	none := `,"Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}`
	signed := `,"Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"AWS_IAM"}}`
	via := `,"Condition":{"Bool":{"lambda:InvokedViaFunctionUrl":true}}`
	for text, want := range map[string]openCalls{
		allow(`"*"`, "lambda:InvokeFunctionUrl", none):                           {address: yes, bound: true},
		allow(`"*"`, "lambda:InvokeFunctionUrl", signed):                         {bound: true},
		allow(`{"AWS":["*"]}`, "lambda:*", ""):                                   {address: yes, through: yes, directly: yes},
		allow(`"*"`, "lambda:InvokeFunctionUrl", org):                            {address: maybe, bound: true},
		allow(`"*"`, "lambda:InvokeFunction", via):                               {through: yes, bound: true},
		allow(`"*"`, "lambda:InvokeFunction", ""):                                {through: yes, directly: yes},
		allow(`"*"`, "lambda:InvokeFunction", org):                               {through: maybe, directly: maybe},
		allow(`"*"`, "lambda:GetFunction", ""):                                   {other: true},
		allow(`{"Service":"sns.amazonaws.com"}`, "lambda:InvokeFunctionUrl", ""): {},
	} {
		if got := openToAll(read(text), "NONE"); got != want {
			t.Errorf("%s: %+v, want %+v", text, got, want)
		}
	}
}

func TestListenersAndTLS(t *testing.T) {
	for policy, want := range map[string]float64{
		"ELBSecurityPolicy-2016-08": 1.0, "ELBSecurityPolicy-TLS-1-0-2015-04": 1.0, "ELBSecurityPolicy-TLS-1-1-2017-01": 1.1,
		"ELBSecurityPolicy-TLS-1-2-Ext-2018-06": 1.2, "ELBSecurityPolicy-TLS13-1-3-2021-06": 1.3, "ELBSecurityPolicy-TLS13-1-0-2021-06": 1.0,
		"ELBSecurityPolicy-FS-1-2-Res-2020-10": 1.2, "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04": 1.2, "ELBSecurityPolicy-FS-2018-06": 1.0, "ELBSecurityPolicy-2015-05": 1.0, "a-policy-of-tomorrow": 0,
	} {
		if got, _ := minTLS(policy); got != want {
			t.Errorf("%s: %v", policy, got)
		}
	}
	redirect := listener{Port: 80, Protocol: "HTTP"}
	redirect.Actions = append(redirect.Actions, struct {
		Type     string `xml:"Type"`
		Redirect string `xml:"RedirectConfig>Protocol"`
	}{"redirect", "HTTPS"})
	https := listener{Port: 443, Protocol: "HTTPS", Policy: "ELBSecurityPolicy-TLS13-1-2-2021-06"}
	for i, tt := range []struct {
		list []listener
		tls  any
	}{
		{[]listener{redirect, https}, true},
		{[]listener{https, {Port: 8080, Protocol: "HTTP"}}, false},
		// Plain TCP may carry TLS of its own.
		{[]listener{{Port: 5432, Protocol: "TCP"}}, nil},
		{nil, nil},
	} {
		p := map[string]any{}
		listening(tt.list, p)
		if p[model.PropTLSRequired] != tt.tls {
			t.Errorf("case %d: %v", i, p)
		}
	}
}

func TestImageNodes(t *testing.T) {
	digest := "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if got := imageNode("example.com/a@" + digest); got != "image:"+digest {
		t.Error(got)
	}
	if got := imageNode("example.com/a@sha256:short"); got != "image:ref:example.com/a@sha256:short" {
		t.Error(got)
	}
}
