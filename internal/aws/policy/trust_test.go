package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	roleARN  = "arn:aws:iam::111122223333:role/target"
	github   = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	eksIssue = "oidc.eks.eu-west-1.amazonaws.com/id/ABC"
	eks      = "arn:aws:iam::111122223333:oidc-provider/" + eksIssue
	ghSub    = "token.actions.githubusercontent.com:sub"
)

func trustStmt(principal string, more ...string) string {
	return allow("sts:AssumeRole", "", append([]string{principal}, more...)...)
}

func web(provider string, more ...string) string {
	return allow("sts:AssumeRoleWithWebIdentity", "", append([]string{`"Principal":{"Federated":"` + provider + `"}`}, more...)...)
}

func role(t testing.TB, arn string, trust []string, statements ...string) Identity {
	t.Helper()
	r := identity(t, arn, statements...)
	r.Trust = docPtr(t, trust)
	return r
}

func TestTrust(t *testing.T) {
	sts := s(allow("sts:AssumeRole", roleARN))
	cases := []struct {
		name      string
		trust     []string
		identity  []string
		boundary  []string
		assume    string // by alice
		assumable string
		from      []string // others than alice
		subjects  []string
	}{
		{name: "trust names the user", trust: s(trustStmt(by(alice))), assume: "yes", assumable: "false"},
		{name: "account root and IAM", trust: s(trustStmt(by(rootOfOwn))), identity: sts, assume: "yes", assumable: "false"},
		{name: "account id and IAM", trust: s(trustStmt(by(own))), identity: sts, assume: "yes", assumable: "false"},
		{name: "account root without IAM", trust: s(trustStmt(by(rootOfOwn))), assume: "no", assumable: "false"},
		{name: "IAM for another role", trust: s(trustStmt(by(rootOfOwn))), identity: s(allow("sts:AssumeRole", "arn:aws:iam::111122223333:role/x")), assume: "no", assumable: "false"},
		{name: "IAM without trust", trust: s(trustStmt(service("ec2.amazonaws.com"))), identity: sts, assume: "no", assumable: "false"},
		{name: "identity deny", trust: s(trustStmt(by(alice))), identity: s(deny("sts:*", "*")), assume: "no", assumable: "false"},
		{name: "trust deny", trust: s(trustStmt(by(rootOfOwn)), deny("sts:AssumeRole", "", by(alice))), identity: sts, assume: "no", assumable: "false"},
		{name: "boundary", trust: s(trustStmt(by(rootOfOwn))), identity: sts, boundary: s(allow("s3:*", "*")), assume: "no", assumable: "false"},
		{name: "second factor", trust: s(trustStmt(by(alice), when("Bool", "aws:MultiFactorAuthPresent", "true"))), assume: "maybe", assumable: "false"},
		{name: "account root behind a second factor", trust: s(trustStmt(by(rootOfOwn), when("Bool", "aws:MultiFactorAuthPresent", "true"))), identity: sts, assume: "maybe", assumable: "false"},
		{name: "account root but not this user", trust: s(trustStmt(by(rootOfOwn), when("ArnLike", "aws:PrincipalArn", "arn:aws:iam::111122223333:role/*"))), identity: sts, assume: "no", assumable: "false"},
		{name: "anyone may only tag", trust: s(allow("sts:TagSession", "", anyone), trustStmt(by(alice))), assume: "yes", assumable: "false"},
		{name: "another account may only tag", trust: s(allow("sts:TagSession", "", by(other))), assume: "no", assumable: "false"},
		{name: "a web identity without the web action", trust: s(allow("sts:AssumeRole", "", `"Principal":{"Federated":"`+eks+`"}`)), assume: "no", assumable: "false"},
		{name: "another action only", trust: s(allow("sts:TagSession", "", by(alice))), assume: "no", assumable: "false"},
		{name: "anyone", trust: s(trustStmt(anyone)), assume: "yes", assumable: "true", from: []string{everyoneID}},
		{name: "anyone with an external id", trust: s(trustStmt(anyone, when("StringEquals", "sts:ExternalId", "x1"))), assume: "maybe", assumable: "absent", from: []string{"?" + everyoneID}},
		{name: "anyone of the organisation", trust: s(trustStmt(anyone, when("StringEquals", "aws:PrincipalOrgID", "o-abc"))), assume: "maybe", assumable: "false"},
		{name: "anyone of another account", trust: s(trustStmt(anyone, when("StringEquals", "aws:PrincipalAccount", other))), assume: "no", assumable: "false", from: []string{outRoot}},
		{name: "another account", trust: s(trustStmt(by(other))), assume: "no", assumable: "false", from: []string{outRoot}},
		{name: "another account with an external id", trust: s(trustStmt(by(other), when("StringEquals", "sts:ExternalId", "x1"))), assume: "no", assumable: "false", from: []string{"?" + outRoot}},
		{name: "a role of another account", trust: s(trustStmt(by(outRole))), assume: "no", assumable: "false", from: []string{node(outRole)}},
		{name: "a session of another account", trust: s(trustStmt(by("arn:aws:sts::444455556666:assumed-role/ci/run"))), assume: "no", assumable: "false", from: []string{node(outRole)}},

		{name: "GitHub repository", trust: s(web(github, when("StringLike", ghSub, "repo:octo/app:*"))), assume: "no", assumable: "false",
			subjects: []string{"token.actions.githubusercontent.com repo:octo/app:*"}},
		{name: "GitHub owner", trust: s(web(github, when("StringLike", ghSub, "repo:octo/*"))), assume: "no", assumable: "false",
			subjects: []string{"token.actions.githubusercontent.com repo:octo/*"}},
		{name: "GitHub without a subject", trust: s(web(github, when("StringEquals", "token.actions.githubusercontent.com:aud", "sts.amazonaws.com"))), assume: "no", assumable: "true",
			from: []string{everyoneID}, subjects: []string{"token.actions.githubusercontent.com *"}},
		{name: "GitHub any repository", trust: s(web(github, when("StringLike", ghSub, "repo:*"))), assume: "no", assumable: "true",
			from: []string{everyoneID}, subjects: []string{"token.actions.githubusercontent.com repo:*"}},
		{name: "GitHub owners that start alike", trust: s(web(github, when("StringLike", ghSub, "repo:octo*"))), assume: "no", assumable: "true",
			from: []string{everyoneID}, subjects: []string{"token.actions.githubusercontent.com repo:octo*"}},
		{name: "a negated subject limits nothing", trust: s(web(github, when("StringNotEquals", ghSub, "repo:octo/app:ref:x"))), assume: "no", assumable: "true",
			from: []string{everyoneID}, subjects: []string{"token.actions.githubusercontent.com *"}},
		{name: "a cluster's service account", trust: s(web(eks, `"Condition":{"StringEquals":{"`+eksIssue+`:sub":"system:serviceaccount:shop:web","`+eksIssue+`:aud":"sts.amazonaws.com"}}`)), assume: "no", assumable: "false",
			subjects: []string{eksIssue + " system:serviceaccount:shop:web"}},
		{name: "a cluster without a subject", trust: s(web(eks)), assume: "no", assumable: "false", subjects: []string{eksIssue + " *"}},
		{name: "a provider shut out", trust: s(web(eks), deny("sts:*", "", `"Principal":{"Federated":"`+eks+`"}`)), assume: "no", assumable: "false"},
		{name: "SAML has no subject", trust: s(allow("sts:AssumeRoleWithSAML", "", `"Principal":{"Federated":"arn:aws:iam::111122223333:saml-provider/idp"}`)), assume: "no", assumable: "false"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			user := identity(t, alice, c.identity...)
			user.Boundary = docPtr(t, c.boundary)
			target := role(t, roleARN, c.trust)
			got := run([]Identity{user, target})
			if g := edge(got, user.Node, model.EdgeCanAssume, target.Node); g != c.assume {
				t.Errorf("alice = %s, want %s: %+v", g, c.assume, got.Edges)
			}
			from := froms(got, model.EdgeCanAssume, target.Node)
			from = slices.DeleteFunc(from, func(f string) bool { return strings.HasSuffix(f, alice) })
			if !slices.Equal(from, c.from) {
				t.Errorf("from = %v, want %v", from, c.from)
			}
			if g := flag(got, target.Node, model.PropAssumableByAnyone); g != c.assumable {
				t.Errorf("assumable_by_anyone = %s, want %s", g, c.assumable)
			}
			if g := model.Strings(got.Properties[target.Node], model.PropFederatedSubjects); !slices.Equal(g, c.subjects) {
				t.Errorf("subjects = %v, want %v", g, c.subjects)
			}
		})
	}
}

func TestEscalation(t *testing.T) {
	lambdaRole := "arn:aws:iam::111122223333:role/fn"
	ec2Role := "arn:aws:iam::111122223333:role/web"
	bob := "arn:aws:iam::111122223333:user/bob"
	all := allow("*", "*")
	readOnly := allow("s3:GetObject", "*")
	trustedBy := func(arn, svc string, statements ...string) Identity {
		return role(t, arn, s(trustStmt(service(svc+".amazonaws.com"))), statements...)
	}
	adminFn := trustedBy(lambdaRole, "lambda", all)
	weakFn := trustedBy(lambdaRole, "lambda", readOnly)
	unreadFn := weakFn
	unreadFn.Unread = true
	adminWeb := trustedBy(ec2Role, "ec2", all)
	heldRole := role(t, roleARN, s(trustStmt(by(alice))))
	adminHeld := role(t, roleARN, s(trustStmt(service("lambda.amazonaws.com"))), all)
	other := identity(t, bob)
	lambdaLaunch := "iam:PassRole+lambda:CreateFunction+lambda:InvokeFunction"

	cases := []struct {
		name      string
		who       string
		identity  []string
		boundary  []string
		others    []Identity
		admin     string
		escalates string
		methods   []string
		assumes   []string // roles
	}{
		{name: "administrator", identity: s(all), admin: "true", escalates: "false"},
		{name: "power user", identity: s(`{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`), admin: "false", escalates: "false"},
		{name: "all of IAM", identity: s(allow("iam:*", "*")), admin: "false", escalates: "true",
			methods: []string{"iam:AddUserToGroup", "iam:AttachGroupPolicy", "iam:AttachUserPolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile",
				"iam:CreatePolicyVersion", "iam:PutGroupPolicy", "iam:PutUserPolicy", "iam:SetDefaultPolicyVersion", "iam:UpdateLoginProfile"}},
		{name: "everything on some resources only", identity: s(allow("*", "arn:aws:s3:::*")), admin: "false", escalates: "false"},
		{name: "everything behind a second factor", identity: s(allow("*", "*", when("Bool", "aws:MultiFactorAuthPresent", "true"))), admin: "absent", escalates: "absent"},
		{name: "everything but IAM denied", identity: s(all, deny("iam:*", "*")), admin: "false", escalates: "false"},
		{name: "administrator held back by a boundary", identity: s(all), boundary: s(allow("s3:*", "*")), admin: "false", escalates: "false"},
		{name: "a new policy version", identity: s(allow("iam:CreatePolicyVersion", "*")), admin: "false", escalates: "true", methods: []string{"iam:CreatePolicyVersion"}},
		{name: "keys for others", identity: s(allow("iam:CreateAccessKey", "*")), others: []Identity{other}, admin: "false", escalates: "true", methods: []string{"iam:CreateAccessKey"}},
		{name: "keys for oneself", identity: s(allow("iam:CreateAccessKey", "arn:aws:iam::*:user/${aws:username}")), admin: "false", escalates: "false"},
		{name: "keys for oneself by name", identity: s(allow("iam:CreateAccessKey iam:UpdateLoginProfile", alice)), admin: "false", escalates: "false"},
		{name: "a password for another", identity: s(allow("iam:CreateLoginProfile", bob)), admin: "false", escalates: "true", methods: []string{"iam:CreateLoginProfile"}},
		{name: "policy for oneself", identity: s(allow("iam:AttachUserPolicy", alice)), admin: "false", escalates: "true", methods: []string{"iam:AttachUserPolicy"}},
		{name: "policy for another user only", identity: s(allow("iam:AttachUserPolicy", bob)), admin: "false", escalates: "false"},
		{name: "a role policy is no use to a user", identity: s(allow("iam:PutRolePolicy", alice)), admin: "false", escalates: "false"},
		{name: "a role gives itself more", who: app, identity: s(allow("iam:PutRolePolicy", app)), admin: "false", escalates: "true", methods: []string{"iam:PutRolePolicy"}},

		{name: "pass an admin role to a new function", identity: s(allow("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")), others: []Identity{adminFn},
			admin: "false", escalates: "true", methods: []string{lambdaLaunch}, assumes: []string{lambdaRole}},
		{name: "pass a weak role", identity: s(allow("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")), others: []Identity{weakFn},
			admin: "false", escalates: "false", assumes: []string{lambdaRole}},
		{name: "pass a role that was not all read", identity: s(allow("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")), others: []Identity{unreadFn},
			admin: "false", escalates: "true", methods: []string{lambdaLaunch}, assumes: []string{lambdaRole}},
		{name: "no way to run the function", identity: s(allow("iam:PassRole lambda:CreateFunction", "*")), others: []Identity{adminFn}, admin: "false", escalates: "false"},
		{name: "no PassRole", identity: s(allow("lambda:CreateFunction lambda:InvokeFunction", "*")), others: []Identity{adminFn}, admin: "false", escalates: "false"},
		{name: "PassRole alone", identity: s(allow("iam:PassRole", "*")), others: []Identity{adminFn}, admin: "false", escalates: "false"},
		{name: "PassRole for another role", identity: s(allow("iam:PassRole", ec2Role), allow("lambda:*", "*")), others: []Identity{adminFn}, admin: "false", escalates: "true",
			methods: []string{"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration"}},
		{name: "PassRole to this service only", identity: s(allow("iam:PassRole", "*", when("StringEquals", "iam:PassedToService", "ec2.amazonaws.com")), allow("ec2:RunInstances", "*")),
			others: []Identity{adminWeb}, admin: "false", escalates: "true", methods: []string{"iam:PassRole+ec2:RunInstances"}, assumes: []string{ec2Role}},
		{name: "PassRole to another service only", identity: s(allow("iam:PassRole", "*", when("StringEquals", "iam:PassedToService", "lambda.amazonaws.com")), allow("ec2:RunInstances", "*")),
			others: []Identity{adminWeb}, admin: "false", escalates: "false"},
		{name: "a machine with no role to pass", identity: s(allow("iam:PassRole ec2:RunInstances", "*")), admin: "false", escalates: "false"},
		{name: "new function code", identity: s(allow("lambda:UpdateFunctionCode", "*")), others: []Identity{adminFn}, admin: "false", escalates: "true", methods: []string{"lambda:UpdateFunctionCode"}},
		{name: "new code and no function role", identity: s(allow("lambda:UpdateFunctionCode", "*")), admin: "false", escalates: "false"},
		{name: "a command on machines", identity: s(allow("ssm:SendCommand ssm:StartSession", "*")), others: []Identity{adminWeb}, admin: "false", escalates: "true",
			methods: []string{"ssm:SendCommand", "ssm:StartSession"}},
		{name: "a command on a document only", identity: s(allow("ssm:SendCommand", "arn:aws:ssm:*::document/AWS-RunShellScript")), others: []Identity{adminWeb}, admin: "false", escalates: "false"},
		{name: "a command behind a tag", identity: s(allow("ssm:SendCommand", "*", when("StringEquals", "ssm:resourceTag/env", "dev"))), others: []Identity{adminWeb}, admin: "false", escalates: "absent"},
		{name: "the last two of three", identity: s(allow("ec2:StopInstances ec2:StartInstances", "*")), others: []Identity{adminWeb}, admin: "false", escalates: "false"},
		{name: "running the function without making it", identity: s(allow("iam:PassRole lambda:InvokeFunction", "*")), others: []Identity{adminFn}, admin: "false", escalates: "false"},
		{name: "two of three", identity: s(allow("ec2:ModifyInstanceAttribute ec2:StopInstances", "*")), others: []Identity{adminWeb}, admin: "false", escalates: "false"},
		{name: "rewrite the trust of a strong role", identity: s(allow("iam:UpdateAssumeRolePolicy sts:AssumeRole", "*")), others: []Identity{adminHeld}, admin: "false", escalates: "true",
			methods: []string{"iam:UpdateAssumeRolePolicy+sts:AssumeRole"}},
		{name: "rewrite the trust of a weak role", identity: s(allow("iam:UpdateAssumeRolePolicy sts:AssumeRole", "*")), others: []Identity{heldRole}, admin: "false", escalates: "false",
			assumes: []string{roleARN}},
		{name: "give more to a role held already", identity: s(allow("iam:AttachRolePolicy", "*")), others: []Identity{heldRole}, admin: "false", escalates: "true",
			methods: []string{"iam:AttachRolePolicy+sts:AssumeRole"}, assumes: []string{roleARN}},
		{name: "give more to a role not held", identity: s(allow("iam:AttachRolePolicy", "*")), others: []Identity{weakFn}, admin: "false", escalates: "false"},
		{name: "give more and open the trust", identity: s(allow("iam:PutRolePolicy iam:UpdateAssumeRolePolicy", "*")), others: []Identity{weakFn}, admin: "false", escalates: "true",
			methods: []string{"iam:PutRolePolicy+iam:UpdateAssumeRolePolicy"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			who := c.who
			if who == "" {
				who = alice
			}
			id := identity(t, who, c.identity...)
			id.Boundary = docPtr(t, c.boundary)
			got := run(append([]Identity{id}, c.others...))
			if g := flag(got, id.Node, model.PropAdmin); g != c.admin {
				t.Errorf("admin = %s, want %s", g, c.admin)
			}
			if g := flag(got, id.Node, model.PropEscalates); g != c.escalates {
				t.Errorf("escalates = %s, want %s", g, c.escalates)
			}
			if g := model.Strings(got.Properties[id.Node], model.PropEscalation); !slices.Equal(g, c.methods) {
				t.Errorf("methods = %v, want %v", g, c.methods)
			}
			var assumes []string
			for _, e := range got.Edges {
				if e.From == id.Node && e.Type == model.EdgeCanAssume {
					assumes = append(assumes, strings.TrimPrefix(e.To, "identity:aws:"))
				}
			}
			if !slices.Equal(assumes, c.assumes) {
				t.Errorf("assumes = %v, want %v", assumes, c.assumes)
			}
		})
	}
}
