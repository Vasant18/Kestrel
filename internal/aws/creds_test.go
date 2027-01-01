package aws

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	cliAnswer       = `{"Version":1,"AccessKeyId":"ASIACLI0000000000000","SecretAccessKey":"cli-secret","SessionToken":"cli-session"}`
	containerAnswer = `{"AccessKeyId":"ASIACONTAINER0000000","SecretAccessKey":"container-secret","Token":"container-session","Expiration":"2099-01-01T00:00:00Z"}`
)

// signedWith returns the key ids that signed the calls to an operation.
func signedWith(f *fake, operation string) []string {
	var out []string
	for _, c := range f.asked(operation) {
		auth := c.header.Get("Authorization")
		_, after, _ := strings.Cut(auth, "Credential=")
		id, _, _ := strings.Cut(after, "/")
		out = append(out, id)
	}
	return out
}

type commands struct{ run [][]string }

func (c *commands) answer(out string, err error) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		c.run = append(c.run, append([]string{name}, args...))
		return []byte(out), err
	}
}

func signInWith(t *testing.T, env map[string]string, answers map[string]reply, change func(*Options)) (*fake, *Collector, error) {
	t.Helper()
	f, endpoint := newFake(t, answers)
	o := testOptions(t, endpoint, env)
	if change != nil {
		change(&o)
	}
	c, err := New(context.Background(), o)
	return f, c, err
}

func TestProfileGoesThroughTheCLI(t *testing.T) {
	var ran commands
	// A profile is used although the environment has keys.
	f, c, err := signInWith(t, testEnv, nil, func(o *Options) { o.Profile, o.Run = "audit", ran.answer(cliAnswer, nil) })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws", "configure", "export-credentials", "--format", "process", "--profile", "audit"}
	if len(ran.run) != 1 || !slices.Equal(ran.run[0], want) {
		t.Errorf("ran %v", ran.run)
	}
	if got := signedWith(f, "sts:GetCallerIdentity"); !slices.Equal(got, []string{"ASIACLI0000000000000"}) {
		t.Errorf("signed with %v", got)
	}
	if c.Credential() != "profile audit through the AWS CLI" || strings.Contains(c.Credential(), "secret") {
		t.Errorf("credential %q", c.Credential())
	}
	if c.Source().Key() != "aws:111122223333" {
		t.Errorf("source %v", c.Source())
	}
}

// AWS_PROFILE names an identity, so the metadata service is not asked first.
func TestProfileOfTheEnvironment(t *testing.T) {
	var ran commands
	f, c, err := signInWith(t, map[string]string{"AWS_PROFILE": "audit"}, nil, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) })
	if err != nil {
		t.Fatal(err)
	}
	if len(ran.run) != 1 || !slices.Contains(ran.run[0], "audit") || len(f.asked("imds:/latest/api/token")) != 0 {
		t.Errorf("ran %v", ran.run)
	}
	if c.Credential() != "profile audit of AWS_PROFILE through the AWS CLI" {
		t.Errorf("%q", c.Credential())
	}
	// Keys in the environment come first.
	env := map[string]string{"AWS_PROFILE": "audit"}
	for k, v := range testEnv {
		env[k] = v
	}
	ran = commands{}
	if _, _, err := signInWith(t, env, nil, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) }); err != nil || len(ran.run) != 0 {
		t.Errorf("%v, ran %v", err, ran.run)
	}
	if _, _, err := signInWith(t, map[string]string{"AWS_PROFILE": "--debug"}, nil, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) }); err == nil || len(ran.run) != 0 {
		t.Errorf("%v, ran %v", err, ran.run)
	}
}

func TestProfileNameCanNotBeAnOption(t *testing.T) {
	for _, name := range []string{"--no-verify-ssl", "-x", "a\nb"} {
		var ran commands
		_, _, err := signInWith(t, testEnv, nil, func(o *Options) { o.Profile, o.Run = name, ran.answer(cliAnswer, nil) })
		if err == nil || len(ran.run) != 0 {
			t.Errorf("%q: err %v, ran %v", name, err, ran.run)
		}
	}
}

func TestWebIdentity(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	token := "header." + "payload-of-a-test-token.signature"
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": file, "AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/scan"}
	answers := map[string]reply{"sts:AssumeRoleWithWebIdentity": ok(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
		<AccessKeyId>ASIAWEB0000000000000</AccessKeyId><SecretAccessKey>web-secret</SecretAccessKey><SessionToken>web-session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>
		</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)}
	f, c, err := signInWith(t, env, answers, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := f.asked("sts:AssumeRoleWithWebIdentity")[0]
	if call.form.Get("WebIdentityToken") != token || call.header.Get("Authorization") != "" {
		t.Errorf("token or signature: %v", call.header)
	}
	if got := signedWith(f, "sts:GetCallerIdentity"); !slices.Equal(got, []string{"ASIAWEB0000000000000"}) {
		t.Errorf("signed with %v", got)
	}
	if strings.Contains(c.Credential(), token) {
		t.Error("the token is in the description")
	}

	// A refusal that repeats the token must not show it.
	answers["sts:AssumeRoleWithWebIdentity"] = reply{status: 400, body: `<ErrorResponse><Error><Code>InvalidIdentityToken</Code><Message>bad ` + token + `</Message></Error></ErrorResponse>`}
	_, _, err = signInWith(t, env, answers, nil)
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "InvalidIdentityToken") {
		t.Errorf("error: %v", err)
	}
}

func TestContainerCredentials(t *testing.T) {
	token := "container-authorization-" + "token-value"
	env := map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc", "AWS_CONTAINER_AUTHORIZATION_TOKEN": token}
	f, _, err := signInWith(t, env, map[string]reply{"container:Credentials": ok(containerAnswer)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := f.asked("container:Credentials")[0]
	if call.path != "/v2/credentials/abc" || call.header.Get("Authorization") != token {
		t.Errorf("%s %q", call.path, call.header.Get("Authorization"))
	}
	if got := signedWith(f, "sts:GetCallerIdentity"); !slices.Equal(got, []string{"ASIACONTAINER0000000"}) {
		t.Errorf("signed with %v", got)
	}

	// The token of the file wins over the one of the variable.
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("token-from-the-file\n"), 0o600)
	env = map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "https://credentials.example.com/v1", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": file, "AWS_CONTAINER_AUTHORIZATION_TOKEN": token}
	f, _, err = signInWith(t, env, map[string]reply{"container:Credentials": ok(containerAnswer)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.asked("container:Credentials")[0].header.Get("Authorization"); got != "token-from-the-file" {
		t.Errorf("token %q", got)
	}
}

func TestContainerAddressRules(t *testing.T) {
	tests := []struct {
		relative, full string
		allowed        bool
	}{
		{relative: "/v2/credentials", allowed: true},
		{relative: "@evil.example.com/x"},
		{relative: ".evil.example.com/x"},
		{relative: ":80@evil.example.com/x"},
		{full: "https://credentials.example.com/v1", allowed: true},
		{full: "http://127.0.0.1:9000/creds", allowed: true},
		{full: "http://localhost/creds", allowed: true},
		{full: "http://[::1]/creds", allowed: true},
		{full: "http://169.254.170.23/v1/credentials", allowed: true},
		{full: "http://[fd00:ec2::23]/v1/credentials", allowed: true},
		{full: "http://example.com/creds"},
		{full: "http://169.254.170.23.example.com/creds"},
		{full: "http://169.254.169.254/latest"},
		{full: "http://user@127.0.0.1/creds"},
		{full: "file:///etc/passwd"},
		{full: "127.0.0.1/creds"},
	}
	for _, tt := range tests {
		env := map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": tt.relative, "AWS_CONTAINER_CREDENTIALS_FULL_URI": tt.full}
		s := &signIn{getenv: func(k string) string { return env[k] }}
		u, err := s.containerAddress()
		if (err == nil) != tt.allowed {
			t.Errorf("%q %q: %v, %v", tt.relative, tt.full, u, err)
		}
	}
}

// The metadata service is asked with a session only.
func TestInstanceMetadata(t *testing.T) {
	const list = "imds:/latest/meta-data/iam/security-credentials/"
	answers := map[string]reply{
		"imds:/latest/api/token": ok("session-token"),
		list:                     ok("scanner\n"),
		list + "scanner":         ok(`{"Code":"Success","AccessKeyId":"ASIAINSTANCE00000000","SecretAccessKey":"instance-secret","Token":"instance-session","Expiration":"2099-01-01T00:00:00Z"}`),
		"imds:/latest/meta-data/placement/region": ok("eu-west-1"),
	}
	f, c, err := signInWith(t, map[string]string{}, answers, nil)
	if err != nil {
		t.Fatal(err)
	}
	put := f.asked("imds:/latest/api/token")[0]
	if put.method != "PUT" || put.header.Get("X-Aws-Ec2-Metadata-Token-Ttl-Seconds") != "21600" {
		t.Errorf("%s %v", put.method, put.header)
	}
	for _, path := range []string{list, list + "scanner"} {
		for _, call := range f.asked(path) {
			if call.method != "GET" || call.header.Get("X-Aws-Ec2-Metadata-Token") != "session-token" {
				t.Errorf("%s without the session", path)
			}
		}
	}
	if got := signedWith(f, "sts:GetCallerIdentity"); !slices.Equal(got, []string{"ASIAINSTANCE00000000"}) {
		t.Errorf("signed with %v", got)
	}
	if calls := f.asked("sts:GetCallerIdentity"); calls[0].region != "eu-west-1" || !strings.Contains(c.Credential(), "IMDSv2") {
		t.Errorf("region %s, %s", calls[0].region, c.Credential())
	}
}

func TestNoMetadataWithoutASession(t *testing.T) {
	var ran commands
	answers := map[string]reply{"imds:/latest/api/token": {status: 403, body: ""}}
	f, c, err := signInWith(t, map[string]string{}, answers, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) })
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range f.calls {
		if call.service == "imds" && call.method != "PUT" {
			t.Errorf("asked %s without a session", call.op)
		}
	}
	if c.Credential() != "the AWS CLI" || len(ran.run) != 1 {
		t.Errorf("%q, ran %v", c.Credential(), ran.run)
	}

	f, _, err = signInWith(t, map[string]string{"AWS_EC2_METADATA_DISABLED": "TRUE"}, answers, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) })
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range f.calls {
		if call.service == "imds" {
			t.Error("the metadata service was asked although it is turned off")
		}
	}
}

func TestNoCredentials(t *testing.T) {
	_, _, err := signInWith(t, map[string]string{"AWS_EC2_METADATA_DISABLED": "true"}, nil, func(o *Options) {
		o.Run = func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("aws is not installed")
		}
	})
	if err == nil || !strings.Contains(err.Error(), "no credentials were found") {
		t.Errorf("error: %v", err)
	}
}

// Keys that do not work are an error; no other identity is tried.
func TestNoQuietFallback(t *testing.T) {
	var ran commands
	_, _, err := signInWith(t, testEnv, map[string]reply{"sts:GetCallerIdentity": failure(403, "InvalidClientTokenId")},
		func(o *Options) { o.Run = ran.answer(cliAnswer, nil) })
	if err == nil || len(ran.run) != 0 || strings.Contains(err.Error(), testEnv["AWS_SECRET_ACCESS_KEY"]) {
		t.Errorf("error %v, ran %v", err, ran.run)
	}
	_, _, err = signInWith(t, map[string]string{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}, nil, func(o *Options) { o.Run = ran.answer(cliAnswer, nil) })
	if err == nil || len(ran.run) != 0 {
		t.Errorf("half a key: %v, ran %v", err, ran.run)
	}
}

func TestAssumeRole(t *testing.T) {
	answers := map[string]reply{"sts:AssumeRole": ok(`<AssumeRoleResponse><AssumeRoleResult><Credentials>
		<AccessKeyId>ASIAASSUMED000000000</AccessKeyId><SecretAccessKey>assumed-secret</SecretAccessKey><SessionToken>assumed-session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>
		</Credentials></AssumeRoleResult></AssumeRoleResponse>`)}
	role := "arn:aws:iam::444455556666:role/audit/kestrel"
	f, c, err := signInWith(t, testEnv, answers, func(o *Options) { o.AssumeRole = role })
	if err != nil {
		t.Fatal(err)
	}
	if got := signedWith(f, "sts:AssumeRole"); !slices.Equal(got, []string{"AKIAIOSFODNN7EXAMPLE"}) {
		t.Errorf("the role is taken on with %v", got)
	}
	if f.asked("sts:AssumeRole")[0].form.Get("RoleArn") != role {
		t.Error("another role was asked for")
	}
	if got := signedWith(f, "sts:GetCallerIdentity"); !slices.Equal(got, []string{"ASIAASSUMED000000000"}) {
		t.Errorf("signed with %v", got)
	}
	if token := f.asked("sts:GetCallerIdentity")[0].header.Get("X-Amz-Security-Token"); token != "assumed-session" {
		t.Errorf("session token %q", token)
	}
	if c.Credential() != "environment variables, then the role "+role {
		t.Errorf("%q", c.Credential())
	}

	for _, bad := range []string{"audit", "arn:aws:iam::1:role/x", "arn:aws:iam::444455556666:user/x", "arn:aws:iam::444455556666:role/a b"} {
		if _, _, err := signInWith(t, testEnv, answers, func(o *Options) { o.AssumeRole = bad }); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestPartitions(t *testing.T) {
	for region, host := range map[string]string{"cn-northwest-1": "sts.cn-northwest-1.amazonaws.com.cn", "us-gov-east-1": "sts.us-gov-east-1.amazonaws.com"} {
		env := map[string]string{"AWS_REGION": region}
		for k, v := range testEnv {
			env[k] = v
		}
		c, err := newClient("")
		if err != nil {
			t.Fatal(err)
		}
		c.part = partitionOf(region)
		r, err := c.request(context.Background(), request{op: "sts:GetCallerIdentity", region: region})
		if err != nil || r.URL.Host != host {
			t.Errorf("%s: %v %v", region, r.URL, err)
		}
	}
	for _, regions := range [][]string{{"evil.example.com/"}, {"us-east-1", "evil.example.com/"}} {
		if _, _, err := signInWith(t, testEnv, nil, func(o *Options) { o.Regions = regions }); err == nil {
			t.Errorf("%v was accepted", regions)
		}
	}
}

// Keys that end are renewed before they do.
func TestRenewal(t *testing.T) {
	now := testNow
	n := 0
	cache := &credentialCache{now: func() time.Time { return now }, fresh: func(context.Context) (keys, error) {
		n++
		if n >= 3 {
			return keys{}, errors.New("no")
		}
		return keys{AccessKeyID: strings.Repeat("A", n), Expires: now.Add(time.Hour)}, nil
	}}
	for _, step := range []struct {
		later time.Duration
		id    string
		fails bool
	}{{0, "A", false}, {50 * time.Minute, "A", false}, {6 * time.Minute, "AA", false}, {57 * time.Minute, "AA", false}, {time.Hour, "", true}} {
		now = now.Add(step.later)
		k, err := cache.get(context.Background())
		if (err != nil) != step.fails || k.AccessKeyID != step.id {
			t.Errorf("after %v: %q %v, want %q", step.later, k.AccessKeyID, err, step.id)
		}
	}
}

// What a helper printed may be a credential, so no error quotes it.
func TestPrintedCredentialsAreNotQuoted(t *testing.T) {
	const canary = "printed-credential-canary"
	_, err := runCommand(context.Background(), "/bin/sh", "-c", "echo "+canary+"; echo refused >&2; exit 1")
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("a failed command: %v", err)
	}
	if _, err := parseKeys([]byte(canary)); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("an answer that is not one: %v", err)
	}
}
