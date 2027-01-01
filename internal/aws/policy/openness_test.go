package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// webTrust judges a role whose trust is one web identity statement.
func webTrust(t *testing.T, issuer, condition string, more ...string) (assumable, everyone string) {
	t.Helper()
	members := []string{}
	if condition != "" {
		members = append(members, `"Condition":`+condition)
	}
	provider := "arn:aws:iam::" + own + ":oidc-provider/" + issuer
	if !strings.Contains(issuer, "/") && builtInProviders[issuer] != nil && slices.Contains(more, "built in") {
		provider = issuer
	}
	r := role(t, roleARN, s(web(provider, members...)))
	got := run([]Identity{r})
	return flag(got, r.Node, model.PropAssumableByAnyone), edge(got, everyoneID, model.EdgeCanAssume, r.Node)
}

// The issuers AWS lists as shared, and the claim that says whose token it is.
func TestSharedIssuersNeedATenant(t *testing.T) {
	cases := []struct{ issuer, key, pinned, loose string }{
		{"cognito-identity.amazonaws.com", "cognito-identity.amazonaws.com:aud", "eu-west-1:0000-pool", "eu-west-1:*"},
		{"sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d", "sts:RoleSessionName", "MicrosoftSentinel_abc", "*"},
		{"agent.buildkite.com", "agent.buildkite.com:sub", "organization:acme:pipeline:*", "organization:*"},
		{"oidc.codefresh.io", "oidc.codefresh.io:sub", "account:64a:*", "account:*"},
		{"studio.datachain.ai/api", "studio.datachain.ai/api:sub", "studio:acme:*", "studio:*"},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com:sub", "repo:octo/*", "repo:octo*"},
		{"oidc-configuration.audit-log.githubusercontent.com", "oidc-configuration.audit-log.githubusercontent.com:sub", "https://github.com/acme", "https://github.com/*"},
		{"vstoken.actions.githubusercontent.com", "vstoken.actions.githubusercontent.com:sub", "repo:octo/app:*", "repo:*"},
		{"gitlab.com", "gitlab.com:sub", "project_path:group/*", "project_path:*"},
		{"rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7", "rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7:sub", "system:serviceaccount:turbo:t8c", "system:*"},
		{"oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu", "oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu:sub", "system:serviceaccount:turbo:t8c", "*"},
		{"api.pulumi.com/oidc", "api.pulumi.com/oidc:aud", "acme", "*"},
		{"sandboxes.cloud", "sandboxes.cloud:aud", "acme", "a*"},
		{"scalr.io", "scalr.io:sub", "account:acme:*", "account:*"},
		{"tokens.cloud.shisho.dev", "tokens.cloud.shisho.dev:sub", "org:acme:*", "org:*"},
		{"app.terraform.io", "app.terraform.io:sub", "organization:acme:project:*", "organization:*"},
		{"proidc.upbound.io", "proidc.upbound.io:sub", "mcp:acme/prod:*", "mcp:*"},
		{"oidc.vercel.com", "oidc.vercel.com:aud", "https://vercel.com/acme", "https://vercel.com/*"},
	}
	for _, c := range cases {
		if a, e := webTrust(t, c.issuer, ""); a != "true" || e != "yes" {
			t.Errorf("%s with no condition: assumable %s, everyone %s", c.issuer, a, e)
		}
		if a, e := webTrust(t, c.issuer, `{"StringLike":{"`+c.key+`":"`+c.pinned+`"}}`); a != "false" || e != "no" {
			t.Errorf("%s pinned by %q: assumable %s, everyone %s", c.issuer, c.pinned, a, e)
		}
		if a, e := webTrust(t, c.issuer, `{"StringLike":{"`+c.key+`":"`+c.loose+`"}}`); a != "true" || e != "yes" {
			t.Errorf("%s with %q: assumable %s, everyone %s", c.issuer, c.loose, a, e)
		}
		// One pinned value does not help when another is loose.
		if a, _ := webTrust(t, c.issuer, `{"StringLike":{"`+c.key+`":["`+c.pinned+`","`+c.loose+`"]}}`); a != "true" {
			t.Errorf("%s with a pinned and a loose value: assumable %s", c.issuer, a)
		}
	}
	// The service accounts of a hosted cluster have the same names in every one.
	for _, issuer := range []string{"oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu", "rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7"} {
		if a, _ := webTrust(t, issuer, `{"StringLike":{"`+issuer+`:sub":"system:serviceaccount:turbo:*"}}`); a != "true" {
			t.Errorf("%s with a pattern: assumable %s", issuer, a)
		}
	}
	// A provider of one organisation's own needs no condition.
	for _, issuer := range []string{eksIssue, "login.example.com", "app.terraform.io.example.com", "accounts.google.com",
		"token.actions.githubusercontent.com/acme-enterprise"} {
		if a, e := webTrust(t, issuer, ""); a != "false" || e != "no" {
			t.Errorf("%s: assumable %s, everyone %s", issuer, a, e)
		}
	}
	// Named without a provider of the account, these take a token from any app.
	for issuer, key := range map[string]string{
		"accounts.google.com": "accounts.google.com:aud", "www.amazon.com": "www.amazon.com:app_id",
		"graph.facebook.com": "graph.facebook.com:app_id", "cognito-identity.amazonaws.com": "cognito-identity.amazonaws.com:aud",
	} {
		if a, e := webTrust(t, issuer, "", "built in"); a != "true" || e != "yes" {
			t.Errorf("%s built in: assumable %s, everyone %s", issuer, a, e)
		}
		if a, e := webTrust(t, issuer, `{"StringEquals":{"`+key+`":"my-app"}}`, "built in"); a != "false" || e != "no" {
			t.Errorf("%s built in with an app: assumable %s, everyone %s", issuer, a, e)
		}
	}
}

func TestNamesAStrangerMayChoose(t *testing.T) {
	const get = "s3:GetObject"
	cases := []struct {
		operator, key, value string
		public               string
	}{
		{"StringEquals", "aws:username", "deploy", "true"},
		{"StringLike", "aws:userid", "*:deploy", "true"},
		{"StringLike", "aws:userid", "*", "true"},
		{"StringLike", "aws:userid", "AROA*:deploy", "true"},
		{"StringLike", "aws:userid", "AROAEXAMPLEID:*", "false"},
		{"StringEquals", "aws:userid", "AIDAEXAMPLEID", "false"},
		{"StringLike", "aws:userid", own + ":*", "false"},
		{"StringEquals", "aws:PrincipalTag/team", "a", "true"},
		{"StringEquals", "sts:RoleSessionName", "deploy", "true"},
		{"StringEquals", "aws:SourceIdentity", "deploy", "true"},
		{"StringEquals", "aws:PrincipalType", "AssumedRole", "true"},
		{"IpAddress", "aws:VpcSourceIp", "10.0.0.0/8", "true"},
		{"StringLike", "aws:PrincipalOrgID", "o-*", "true"},
		{"StringEquals", "aws:PrincipalOrgID", "o-abc123", "false"},
		{"StringLike", "aws:PrincipalOrgPaths", "o-*", "true"},
		{"StringLike", "aws:PrincipalOrgPaths", "o-abc123/r-ab12/*", "false"},
		{"StringLike", "aws:SourceOrgID", "*", "true"},
		{"StringLike", "aws:SourceVpc", "vpc-*", "true"},
		{"StringLike", "aws:SourceVpce", "vpce-1*", "true"},
		{"StringEquals", "aws:SourceVpc", "vpc-0abc", "false"},
		{"ArnLike", "aws:SourceVpcArn", "arn:aws:ec2:*:*:vpc/*", "true"},
		{"ArnLike", "aws:SourceArn", "arn:aws:s3:::logs*", "true"},
		{"ArnEquals", "aws:SourceArn", "arn:aws:s3:::logs", "false"},
		{"ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:role/deploy", "true"},
		{"StringLike", "aws:PrincipalAccount", "1111*", "true"},
		{"StringEquals", "kms:CallerAccount", own, "false"},
	}
	for _, c := range cases {
		res := resource(t, bucket, s(allow(get, objs, anyone, when(c.operator, c.key, c.value))))
		if g := flag(run(nil, res), res.Node, model.PropPublic); g != c.public {
			t.Errorf("%s %s %q: public %s, want %s", c.operator, c.key, c.value, g, c.public)
		}
	}
	r := role(t, roleARN, s(trustStmt(anyone, when("StringEquals", "aws:username", "deploy"))))
	got := run([]Identity{r})
	if a, e := flag(got, r.Node, model.PropAssumableByAnyone), edge(got, everyoneID, model.EdgeCanAssume, r.Node); a != "true" || e == "no" {
		t.Errorf("anyone who names a user deploy: assumable %s, everyone %s", a, e)
	}
}

func TestClaimsAndOtherConditionsOfAWebTrust(t *testing.T) {
	const gh = "token.actions.githubusercontent.com"
	claim := func(operator, name, value string) string {
		return `{"` + operator + `":{"` + gh + `:` + name + `":"` + value + `"}}`
	}
	and := func(a, b string) string { return strings.TrimSuffix(a, "}") + "," + strings.TrimPrefix(b, "{") }
	loose := claim("StringLike", "sub", "repo:*")
	cases := []struct {
		name, condition     string
		assumable, everyone string
	}{
		{"a workflow of one repository", claim("StringEquals", "job_workflow_ref", "me/repo/.github/workflows/d.yml@refs/heads/main"), "false", "no"},
		{"workflows of one owner", claim("StringLike", "job_workflow_ref", "me/*"), "false", "no"},
		{"any workflow", claim("StringLike", "job_workflow_ref", "*"), "true", "yes"},
		{"a workflow only if there is one", claim("StringEqualsIfExists", "job_workflow_ref", "me/repo/x.yml@main"), "true", "yes"},
		{"one repository", claim("StringEquals", "repository", "me/repo"), "false", "no"},
		{"an owner by number", claim("StringEquals", "repository_owner_id", "1234"), "false", "no"},
		{"a repository by number", claim("StringEquals", "repository_id", "1234"), "false", "no"},
		{"an enterprise", claim("StringEquals", "enterprise_id", "12"), "false", "no"},
		// Who started a run does not say whose repository it ran in.
		{"one person", claim("StringEquals", "actor_id", "12"), "absent", "maybe"},
		{"a bot that runs in every repository", claim("StringEquals", "actor", "dependabot[bot]"), "absent", "maybe"},
		{"one person and one repository owner", `{"StringEquals":{"` + gh + `:actor_id":"12","` + gh + `:repository_owner_id":"34"}}`, "false", "no"},
		{"an environment anyone can name", claim("StringEquals", "environment", "production"), "true", "yes"},
		{"a branch anyone has", claim("StringEquals", "ref", "refs/heads/main"), "true", "yes"},
		{"a loose subject and one repository", and(loose, claim("StringEquals", "repository", "me/repo")), "true", "yes"},
		{"a custom subject that starts with what anyone picks", claim("StringLike", "sub", "environment:prod:*"), "true", "yes"},
		{"an audience anyone can ask for", claim("StringEquals", "aud", "sts.amazonaws.com"), "true", "yes"},
		{"a claim AWS has no key for", claim("StringEquals", "repository_owner", "me"), "absent", "maybe"},
		{"a source address", `{"StringLike":{"` + gh + `:sub":"repo:*"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`, "false", "maybe"},
		{"a tag of the role", `{"StringLike":{"` + gh + `:sub":"repo:*"},"StringEquals":{"aws:ResourceTag/env":"prod"}}`, "absent", "maybe"},
		{"TLS", `{"StringLike":{"` + gh + `:sub":"repo:*"},"Bool":{"aws:SecureTransport":"true"}}`, "true", "yes"},
		{"a condition no stranger meets", `{"StringLike":{"` + gh + `:sub":"repo:*"},"StringEquals":{"aws:SourceAccount":"111122223333"}}`, "false", "no"},
	}
	for _, c := range cases {
		// "a loose subject and one repository" has both claims under one operator
		// each, and the repository is enough.
		if c.name == "a loose subject and one repository" {
			c.condition = `{"StringLike":{"` + gh + `:sub":"repo:*"},"StringEquals":{"` + gh + `:repository":"me/repo"}}`
			c.assumable, c.everyone = "false", "no"
		}
		if a, e := webTrust(t, gh, c.condition); a != c.assumable || e != c.everyone {
			t.Errorf("%s: assumable %s everyone %s, want %s %s", c.name, a, e, c.assumable, c.everyone)
		}
	}
	r := role(t, roleARN, s(web("arn:aws:iam::"+own+":oidc-provider/"+gh, `"Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`)))
	for _, e := range run([]Identity{r}).Edges {
		if e.From == everyoneID && model.String(e.Properties, model.PropCondition) != "aws:SourceIp" {
			t.Errorf("condition %q", model.String(e.Properties, model.PropCondition))
		}
	}
	// A Deny that hangs on a condition marks the edge.
	r = role(t, roleARN, s(web("arn:aws:iam::"+own+":oidc-provider/"+gh),
		deny("sts:AssumeRoleWithWebIdentity", "", `"Principal":{"Federated":"arn:aws:iam::`+own+`:oidc-provider/`+gh+`"}`,
			when("StringNotLike", gh+":sub", "repo:me/*"))))
	if g := edge(run([]Identity{r}), everyoneID, model.EdgeCanAssume, r.Node); g != "maybe" {
		t.Errorf("behind a deny: %s", g)
	}
}

func TestFunctionAddressAndPolicy(t *testing.T) {
	address := allow("lambda:InvokeFunctionUrl", fn, anyone, when("StringEquals", "lambda:FunctionUrlAuthType", "NONE"))
	through := allow("lambda:InvokeFunction", fn, anyone, when("Bool", "lambda:InvokedViaFunctionUrl", "true"))
	signed := allow("lambda:InvokeFunctionUrl", fn, anyone)
	direct := allow("lambda:InvokeFunction", fn, anyone)
	cases := []struct {
		name   string
		url    *string
		policy []string
		public string
	}{
		{"an open address", ptr("NONE"), s(address), "true"},
		{"in lower case", ptr("none"), s(address), "true"},
		{"the address now asks for a signature", ptr("AWS_IAM"), s(address), "false"},
		{"the address is gone", ptr(""), s(address), "false"},
		{"the address was not read", nil, s(address), "absent"},
		{"a call through an address that is gone", ptr(""), s(through), "false"},
		{"a call through an open address", ptr("NONE"), s(through), "true"},
		{"an address that is gone, with no condition", ptr(""), s(signed), "false"},
		{"any account may sign", ptr("AWS_IAM"), s(signed), "true"},
		{"direct calls do not need an address", ptr(""), s(direct), "true"},
		{"direct calls, address not read", nil, s(direct, address), "true"},
		{"the left-over beside another account", ptr(""), s(address, allow("lambda:InvokeFunction", fn, by(other))), "false"},
	}
	for _, c := range cases {
		res := resource(t, fn, c.policy)
		res.FunctionURL = c.url
		if g := flag(run(nil, res), res.Node, model.PropPublic); g != c.public {
			t.Errorf("%s: public %s, want %s", c.name, g, c.public)
		}
	}
}
