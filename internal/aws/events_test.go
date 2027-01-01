package aws

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// record builds a CloudTrail record from the members that differ.
func record(members string) []byte {
	base := `{"eventID":"e-1","eventTime":"2026-05-01T10:20:30Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser",
		"awsRegion":"us-east-1","sourceIPAddress":"192.0.2.7","userAgent":"aws-cli/2","recipientAccountId":"111122223333"`
	if members != "" {
		base += "," + members
	}
	return []byte(base + "}")
}

func shown(b *bool) string {
	switch {
	case b == nil:
		return "nil"
	case *b:
		return "true"
	}
	return "false"
}

func TestParseEvent(t *testing.T) {
	const user = "identity:aws:arn:aws:iam::111122223333:user/alice"
	const appRole = "identity:aws:arn:aws:iam::111122223333:role/team/app"
	iamUser := `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/alice","accountId":"111122223333","userName":"alice"}`
	cases := []struct {
		name                                string
		members                             string
		actor, kind, target                 string
		succeeded, mfa, root, anonymousUser string
	}{
		{name: "a user", members: iamUser, actor: user, kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "a role with a path", members: `"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/app/i-1","accountId":"111122223333",
				"sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111122223333:role/team/app"},"attributes":{"mfaAuthenticated":"false"}}}`,
			actor: appRole, kind: "role", succeeded: "true", mfa: "false", root: "false", anonymousUser: "false"},
		{name: "a session without an issuer is not guessed", members: `"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/app/i-1"}`,
			actor: "arn:aws:sts::111122223333:assumed-role/app/i-1", kind: "role", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "root", members: `"userIdentity":{"type":"Root","arn":"arn:aws:iam::111122223333:root","sessionContext":{"attributes":{"mfaAuthenticated":"true"}}}`,
			actor: "identity:aws:arn:aws:iam::111122223333:root", kind: "root", succeeded: "true", mfa: "true", root: "true", anonymousUser: "false"},
		{name: "a federated user", members: `"userIdentity":{"type":"FederatedUser","arn":"arn:aws:sts::111122223333:federated-user/x","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111122223333:user/alice"}}}`,
			actor: user, kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "a service", members: `"userIdentity":{"type":"AWSService","invokedBy":"config.amazonaws.com"}`,
			actor: "config.amazonaws.com", kind: "service", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "another account", members: `"userIdentity":{"type":"AWSAccount","principalId":"AIDAEXAMPLE","accountId":"444455556666"}`,
			actor: "identity:aws:arn:aws:iam::444455556666:root", kind: "account", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "anonymous", members: `"userIdentity":{"type":"AWSAccount","principalId":"","accountId":"anonymous"}`,
			actor: "identity:aws:*", kind: "everyone", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "true"},
		{name: "a web identity", members: `"userIdentity":{"type":"WebIdentityUser","principalId":"p:sub","userName":"repo:octo/app"}`,
			actor: "repo:octo/app", kind: "webidentityuser", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "nobody said", members: ``, succeeded: "true", mfa: "nil", root: "nil", anonymousUser: "nil"},
		{name: "an ARN that is not one", members: `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::x:user/a","userName":"a"}`,
			actor: "arn:aws:iam::x:user/a", kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "refused", members: iamUser + `,"errorCode":"AccessDenied","errorMessage":"no"`, actor: user, kind: "user", succeeded: "false", mfa: "nil", root: "false", anonymousUser: "false"},

		{name: "the resource it lists", members: iamUser + `,"resources":[{"ARN":"arn:aws:iam::111122223333:role/x"}],"requestParameters":{"userName":"bob"}`,
			actor: user, kind: "user", target: "arn:aws:iam::111122223333:role/x", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "a user before a policy", members: iamUser + `,"requestParameters":{"policyArn":"arn:aws:iam::aws:policy/AdministratorAccess","userName":"bob"}`,
			actor: user, kind: "user", target: "bob", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "a bucket", members: iamUser + `,"requestParameters":{"bucketName":"data","bucketPolicy":{"x":1}}`,
			actor: user, kind: "user", target: "arn:aws:s3:::data", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "no other parameter is a target", members: iamUser + `,"requestParameters":{"password":"not-a-real-password","secretString":"not-a-real-secret"}`,
			actor: user, kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "a parameter that is not text", members: iamUser + `,"requestParameters":{"name":{"password":"x"}}`,
			actor: user, kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
		{name: "no parameters", members: iamUser + `,"requestParameters":null,"responseElements":null`, actor: user, kind: "user", succeeded: "true", mfa: "nil", root: "false", anonymousUser: "false"},
	}
	for _, c := range cases {
		got, err := parseEvent(record(c.members))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		have := []string{got.Actor, got.ActorKind, got.Target, shown(got.Succeeded), shown(got.MFA), shown(got.Root), shown(got.Anonymous)}
		want := []string{c.actor, c.kind, c.target, c.succeeded, c.mfa, c.root, c.anonymousUser}
		for i := range want {
			if have[i] != want[i] {
				t.Errorf("%s: got %q, want %q", c.name, have, want)
				break
			}
		}
		out, _ := json.Marshal(got)
		if strings.Contains(string(out), "not-a-real") || strings.Contains(string(out), "bucketPolicy") {
			t.Errorf("%s: a request body was kept: %s", c.name, out)
		}
	}
}

func TestParseEventFields(t *testing.T) {
	got, err := parseEvent(record(""))
	want := model.ActivityEvent{
		ID: "e-1", Provider: "aws", Account: "111122223333", Region: "us-east-1", Action: "iam.amazonaws.com:CreateUser",
		SourceAddress: "192.0.2.7", UserAgent: "aws-cli/2", Time: time.Date(2026, 5, 1, 10, 20, 30, 0, time.UTC),
	}
	got.Succeeded = nil
	if err != nil || got != want {
		t.Errorf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestConsoleSignIn(t *testing.T) {
	login := func(more string) model.ActivityEvent {
		t.Helper()
		raw := strings.Replace(string(record(more)), "CreateUser", "ConsoleLogin", 1)
		e, err := parseEvent([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	for _, c := range []struct{ name, members, succeeded, mfa string }{
		{"signed in", `"responseElements":{"ConsoleLogin":"Success"},"additionalEventData":{"MFAUsed":"Yes"}`, "true", "true"},
		{"wrong password", `"responseElements":{"ConsoleLogin":"Failure"},"additionalEventData":{"MFAUsed":"No"}`, "false", "false"},
		{"failed with a message", `"errorMessage":"Failed authentication"`, "false", "nil"},
		{"no answer", ``, "nil", "nil"},
	} {
		e := login(c.members)
		if shown(e.Succeeded) != c.succeeded || shown(e.MFA) != c.mfa {
			t.Errorf("%s: succeeded %s, mfa %s", c.name, shown(e.Succeeded), shown(e.MFA))
		}
	}
}

func TestParseEventRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"not JSON":  "password=not-a-real-password",
		"empty":     "{}",
		"no id":     `{"eventTime":"2026-05-01T10:20:30Z","eventSource":"a","eventName":"b"}`,
		"no time":   `{"eventID":"1","eventSource":"a","eventName":"b"}`,
		"no source": `{"eventID":"1","eventTime":"2026-05-01T10:20:30Z","eventName":"b"}`,
		"no name":   `{"eventID":"1","eventTime":"2026-05-01T10:20:30Z","eventSource":"a"}`,
		"too large": string(record(iamPadding())),
	} {
		_, err := parseEvent([]byte(raw))
		if err == nil || strings.Contains(err.Error(), "not-a-real") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func iamPadding() string { return `"userAgent":"` + strings.Repeat("a", maxEventRecord) + `"` }

func TestParseEventBoundsText(t *testing.T) {
	long := strings.Repeat("x", 5000)
	got, err := parseEvent(record(`"userAgent":"a\u001b[31m` + long + `","requestParameters":{"roleName":"` + long + `"}`))
	if err != nil || len(got.UserAgent) > 303 || len(got.Target) > 515 || strings.ContainsRune(got.UserAgent, 0x1b) {
		t.Errorf("%v: %d %d", err, len(got.UserAgent), len(got.Target))
	}
}
