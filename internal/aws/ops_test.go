package aws

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The few operations whose name does not start with a reading verb. None changes
// a resource.
var otherReads = map[string]string{
	"sts:AssumeRole":                "gives the caller a session",
	"sts:AssumeRoleWithWebIdentity": "gives the caller a session",
	"iam:GenerateCredentialReport":  "makes the report that is then read",
	"imds:Token":                    "opens the metadata session that reading needs",
}

var reading = regexp.MustCompile(`^(Get|List|Describe|Lookup)`)

func TestEveryOperationIsARead(t *testing.T) {
	for name, o := range operations {
		if name != o.name {
			t.Errorf("%s is listed as %s", o.name, name)
		}
		if _, known := services[strings.Split(name, ":")[0]]; !known {
			t.Errorf("%s: no such service", name)
		}
		if otherReads[name] != "" {
			continue
		}
		if o.method != http.MethodGet && o.method != http.MethodPost {
			t.Errorf("%s uses %s", name, o.method)
		}
		if name != "container:Credentials" && !reading.MatchString(o.action()) {
			t.Errorf("%s does not read", name)
		}
	}
	for _, p := range Permissions() {
		_, action, _ := strings.Cut(p.Permission, ":")
		if !reading.MatchString(action) && !slices.Contains([]string{"sts:AssumeRole", "iam:GenerateCredentialReport", "kms:Decrypt"}, p.Permission) {
			t.Errorf("%s asks for %s", p.Operation, p.Permission)
		}
		if strings.Contains(p.Permission, "*") || strings.Contains(p.Permission, "SecretValue") || p.For == "" {
			t.Errorf("%+v", p)
		}
	}
}

func TestRole(t *testing.T) {
	var policy struct {
		Version   string
		Statement []struct {
			Effect   string
			Action   []string
			Resource string
		}
	}
	if err := json.Unmarshal([]byte(Role()), &policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.Statement) != 1 || policy.Statement[0].Effect != "Allow" {
		t.Fatalf("%+v", policy)
	}
	actions := policy.Statement[0].Action
	for _, want := range []string{"ec2:DescribeInstances", "iam:GetAccountAuthorizationDetails", "s3:ListAllMyBuckets", "cloudtrail:LookupEvents"} {
		if !slices.Contains(actions, want) {
			t.Errorf("%s is missing", want)
		}
	}
	// What only a flag needs is not in the smallest role.
	for _, not := range []string{"s3:GetObject", "s3:ListBucket", "kms:Decrypt", "sts:AssumeRole"} {
		if slices.Contains(actions, not) {
			t.Errorf("%s is in the role", not)
		}
	}
	if !slices.IsSorted(actions) || len(Role()) > 6144 {
		t.Errorf("%d actions, %d characters", len(actions), len(Role()))
	}
}

// The requests that are built for the real service pass the gate.
func TestBuiltRequestsPassTheGate(t *testing.T) {
	for _, partition := range []string{"us-east-1", "cn-north-1", "us-gov-west-1"} {
		c, err := newClient("")
		if err != nil {
			t.Fatal(err)
		}
		c.part = partitionOf(partition)
		for name, o := range operations {
			if o.service().protocol == protoMetadata {
				continue
			}
			args := []string{"first", "second"}
			if name == "s3:GetObject" {
				args = []string{"bucket", "a/b c?d#e%f+g/../h"}
			}
			r, err := c.request(context.Background(), request{op: name, region: partition, account: testAccount, args: args})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := c.gate.check(name, r); err != nil {
				t.Errorf("%s in %s: %v (%s)", name, partition, err, r.URL)
			}
			if r.URL.Scheme != "https" || !strings.Contains(r.URL.Host, c.part.suffix) && !strings.HasPrefix(name, "iam:") {
				t.Errorf("%s goes to %s", name, r.URL)
			}
		}
	}
}

func TestGateRefuses(t *testing.T) {
	form := "application/x-www-form-urlencoded"
	good := "Action=DescribeInstances&Version=2016-11-15"
	tests := []struct {
		name, op, method, url, body string
		header                      map[string]string
		change                      func(*http.Request)
	}{
		{name: "unlisted", op: "ec2:TerminateInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: "Action=TerminateInstances&Version=2016-11-15"},
		{name: "another action in the form", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: "Action=TerminateInstances&Version=2016-11-15"},
		{name: "two actions", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: good + "&Action=TerminateInstances"},
		{name: "another version", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: "Action=DescribeInstances&Version=1"},
		{name: "action in the address", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/?Action=TerminateInstances", body: good},
		{name: "no body", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/"},
		{name: "another method", op: "ec2:DescribeInstances", method: "GET", url: "https://ec2.us-east-1.amazonaws.com/", body: good},
		{name: "another host", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com.example.com/", body: good},
		{name: "another service", op: "ec2:DescribeInstances", method: "POST", url: "https://iam.amazonaws.com/", body: good},
		{name: "a made-up region", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.example.amazonaws.com/", body: good},
		{name: "plain http", op: "ec2:DescribeInstances", method: "POST", url: "http://ec2.us-east-1.amazonaws.com/", body: good},
		{name: "a Host header of another", op: "ec2:DescribeInstances", method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: good,
			change: func(r *http.Request) { r.Host = "ec2.eu-west-1.amazonaws.com" }},
		{name: "another target", op: "kms:ListKeys", method: "POST", url: "https://kms.us-east-1.amazonaws.com/", body: "{}",
			header: map[string]string{"X-Amz-Target": "TrentService.ScheduleKeyDeletion"}},
		{name: "a secret value", op: "secretsmanager:ListSecrets", method: "POST", url: "https://secretsmanager.us-east-1.amazonaws.com/", body: "{}",
			header: map[string]string{"X-Amz-Target": "secretsmanager.GetSecretValue"}},
		{name: "delete", op: "s3:GetBucketPolicy", method: "DELETE", url: "https://s3.us-east-1.amazonaws.com/b?policy="},
		{name: "another subresource", op: "s3:GetBucketPolicy", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b?tagging="},
		{name: "no subresource", op: "s3:GetBucketPolicy", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b"},
		{name: "a second subresource", op: "s3:GetBucketPolicy", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b?policy=&acl="},
		{name: "an object instead of a setting", op: "s3:GetBucketAcl", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b/k?acl="},
		{name: "a setting instead of an object", op: "s3:GetObject", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b/k?acl="},
		{name: "a copy", op: "s3:GetObject", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b/k",
			header: map[string]string{"X-Amz-Copy-Source": "/other/key"}},
		{name: "a path that climbs", op: "eks:DescribeCluster", method: "GET", url: "https://eks.us-east-1.amazonaws.com/clusters/.."},
		{name: "a longer path", op: "eks:DescribeCluster", method: "GET", url: "https://eks.us-east-1.amazonaws.com/clusters/a/b"},
		{name: "the code of a function", op: "lambda:ListFunctions", method: "GET", url: "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/f"},
		{name: "another metadata host", op: "imds:Get", method: "GET", url: "http://169.254.169.253/latest/meta-data/iam/security-credentials/"},
		{name: "outside the metadata", op: "imds:Get", method: "GET", url: "http://169.254.169.254/latest/user-data"},
		{name: "a container address that was not given", op: "container:Credentials", method: "GET", url: "http://169.254.170.2/v2/credentials"},
	}
	g := &gate{}
	for _, tt := range tests {
		var body io.Reader
		if tt.body != "" {
			body = strings.NewReader(tt.body)
		}
		r, err := http.NewRequest(tt.method, tt.url, body)
		if err != nil {
			t.Fatal(err)
		}
		if tt.method == "POST" && !strings.HasPrefix(tt.body, "{") {
			r.Header.Set("Content-Type", form)
		}
		for k, v := range tt.header {
			r.Header.Set(k, v)
		}
		if tt.change != nil {
			tt.change(r)
		}
		if err := g.check(tt.op, r); err == nil {
			t.Errorf("%s: allowed", tt.name)
		}
	}

	// With an endpoint nothing goes anywhere else.
	g = &gate{endpoint: &url.URL{Scheme: "http", Host: "127.0.0.1:1"}}
	r, _ := http.NewRequest("POST", "https://ec2.us-east-1.amazonaws.com/", strings.NewReader(good))
	if err := g.check("ec2:DescribeInstances", r); err == nil {
		t.Error("a request past the endpoint was allowed")
	}
}

// Credentials are asked only of the address that the environment gave.
func TestGateContainerAddress(t *testing.T) {
	g := &gate{container: &url.URL{Scheme: "http", Host: "169.254.170.2", Path: "/v2/credentials"}}
	for address, ok := range map[string]bool{
		"http://169.254.170.2/v2/credentials":     true,
		"http://example.com/v2/credentials":       false,
		"http://169.254.170.23/v2/credentials":    false,
		"https://169.254.170.2/v2/credentials":    false,
		"http://169.254.170.2/v2/other":           false,
		"http://169.254.170.2/v2/credentials?a=1": false,
	} {
		r, err := http.NewRequest("GET", address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := g.check("container:Credentials", r); (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// Nothing that the gate refuses leaves the client.
func TestRefusedRequestIsNotSent(t *testing.T) {
	f, endpoint := newFake(t, nil)
	c, err := newClient(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.send(context.Background(), request{op: "ec2:RunInstances", region: "us-east-1"}, nil)
	if err == nil || len(f.calls) != 0 {
		t.Errorf("err %v, %d requests", err, len(f.calls))
	}
	r, err := c.request(context.Background(), request{op: "ec2:DescribeInstances", region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.api.Do(context.Background(), "ec2:DescribeVolumes", r, nil); err == nil || len(f.calls) != 0 {
		t.Errorf("a request under another name: err %v, %d requests", err, len(f.calls))
	}
}

func TestEndpointMustBeLocal(t *testing.T) {
	for _, endpoint := range []string{"https://example.com", "http://192.0.2.1:8080", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "http://user@127.0.0.1", "127.0.0.1:80"} {
		if _, err := newClient(endpoint); err == nil {
			t.Errorf("%s was accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:5000", "http://localhost:4566", "https://[::1]:443"} {
		if _, err := newClient(endpoint); err != nil {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
}
