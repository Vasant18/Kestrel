package kube

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestGate(t *testing.T) {
	base, _ := url.Parse("https://api.example.com:6443/k8s/clusters/c-1")
	request := func(method, address, accept string) *http.Request {
		r, err := http.NewRequest(method, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		return r
	}
	root := "https://api.example.com:6443/k8s/clusters/c-1"
	tests := []struct {
		name, op, method, address, accept string
		secrets, ok                       bool
	}{
		{"list", "pods", "GET", root + "/api/v1/pods?limit=500", plainJSON, false, true},
		{"next page", "pods", "GET", root + "/api/v1/pods?continue=abc&limit=500", plainJSON, false, true},
		{"write", "pods", "POST", root + "/api/v1/pods", plainJSON, false, false},
		{"delete", "pods", "DELETE", root + "/api/v1/pods", plainJSON, false, false},
		{"unknown operation", "exec", "GET", root + "/api/v1/pods", plainJSON, false, false},
		{"another path", "pods", "GET", root + "/api/v1/secrets", plainJSON, false, false},
		{"one object", "pods", "GET", root + "/api/v1/pods/web", plainJSON, false, false},
		{"below the path", "nodes", "GET", root + "/api/v1/nodes/a/proxy/pods", plainJSON, false, false},
		{"no prefix", "pods", "GET", "https://api.example.com:6443/api/v1/pods", plainJSON, false, false},
		{"another host", "pods", "GET", "https://evil.example.com/k8s/clusters/c-1/api/v1/pods", plainJSON, false, false},
		{"another port", "pods", "GET", "https://api.example.com:1/k8s/clusters/c-1/api/v1/pods", plainJSON, false, false},
		{"plain http", "pods", "GET", "http://api.example.com:6443/k8s/clusters/c-1/api/v1/pods", plainJSON, false, false},
		{"watch", "pods", "GET", root + "/api/v1/pods?watch=true", plainJSON, false, false},
		{"secrets not asked for", "secrets", "GET", root + "/api/v1/secrets", metadataList, false, false},
		{"secret names", "secrets", "GET", root + "/api/v1/secrets?limit=500", metadataList, true, true},
		{"secrets with values", "secrets", "GET", root + "/api/v1/secrets", plainJSON, true, false},
		{"secrets with a fallback", "secrets", "GET", root + "/api/v1/secrets", metadataList + ",application/json", true, false},
		{"no accept", "secrets", "GET", root + "/api/v1/secrets", "", true, false},
		{"secrets under another name", "pods", "GET", root + "/api/v1/secrets", plainJSON, true, false},
		{"version with a query", "version", "GET", root + "/version?x=1", plainJSON, false, false},
	}
	for _, tt := range tests {
		err := gate(base, tt.secrets)(tt.op, request(tt.method, tt.address, tt.accept))
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}

	r := request("GET", root+"/api/v1/pods", plainJSON)
	r.Host = "evil.example.com"
	if gate(base, false)("pods", r) == nil {
		t.Error("another Host header was let through")
	}
	r = request("GET", root+"/api/v1/pods", plainJSON)
	r.Body = io.NopCloser(strings.NewReader("{}"))
	if gate(base, false)("pods", r) == nil {
		t.Error("a read with a body was let through")
	}
	r = request("GET", root+"/api/v1/pods", plainJSON)
	r.Header.Add("Accept", "text/plain")
	if gate(base, false)("pods", r) == nil {
		t.Error("a second Accept header was let through")
	}
}

// Every operation is a read, and the role grants no more than what they need.
func TestOperationsAreReads(t *testing.T) {
	seen := map[string]bool{}
	for _, o := range operations {
		if seen[o.name] {
			t.Errorf("%s is listed twice", o.name)
		}
		seen[o.name] = true
		if p := o.permission(); !strings.HasPrefix(p, "list ") && !strings.HasPrefix(p, "get /") {
			t.Errorf("%s needs %q", o.name, p)
		}
		if o.resource == "configmaps" || strings.Contains(o.resource, "/") {
			t.Errorf("%s reads %s", o.name, o.resource)
		}
		if o.resource == "secrets" && (!o.metadata || o.optional != secretNamesFlag) {
			t.Errorf("%s: secrets are only for names, and only when asked", o.name)
		}
	}
	if len(Permissions()) != len(operations) {
		t.Error("permissions and operations differ")
	}

	role := Role()
	var active []string
	for _, line := range strings.Split(role, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			active = append(active, line)
		}
	}
	text := strings.Join(active, "\n")
	for _, bad := range []string{"secrets", "configmaps", "create", "update", "patch", "delete", "watch", "\"*\"", "proxy", "impersonate", "bind,", "escalate"} {
		if strings.Contains(text, bad) {
			t.Errorf("the role holds %q:\n%s", bad, text)
		}
	}
	for _, o := range operations {
		want := o.resource
		if o.url != "" {
			want = o.url
		}
		if o.optional == "" && !strings.Contains(text, want) {
			t.Errorf("the role does not grant %s", want)
		}
	}
	if !strings.Contains(role, "#   resources: [secrets]") {
		t.Error("the role does not show how to opt in to secret names")
	}
}

// Fields that are not read do not stay in memory.
func TestAnnotationsAreDropped(t *testing.T) {
	var got meta
	err := json.Unmarshal([]byte(`{"name":"x","managedFields":[{"manager":"m"}],"annotations":{
		"kubectl.kubernetes.io/last-applied-configuration":"{\"data\":1}",
		"eks.amazonaws.com/role-arn":"arn:aws:iam::111122223333:role/x",
		"container.apparmor.security.beta.kubernetes.io/web":"unconfined",
		"example.com/other":"y",
		"kubernetes.io/ingress.class":5}}`), &got)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range got.Annotations {
		names = append(names, name)
	}
	slices.Sort(names)
	want := "container.apparmor.security.beta.kubernetes.io/web eks.amazonaws.com/role-arn"
	if strings.Join(names, " ") != want {
		t.Errorf("kept %v", names)
	}
}

// The client that signed in asks the gate before it sends.
func TestClientAsksTheGate(t *testing.T) {
	a := newAPI(t, fixture())
	c, err := New(context.Background(), options(t, a.url, "https://api.example.com:6443"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.get(context.Background(), "secrets", nil); err == nil {
		t.Error("secrets were listed without being asked for")
	}
	if n := a.paths()["/api/v1/secrets"]; n != 0 {
		t.Errorf("%d requests for secrets were sent", n)
	}
}
