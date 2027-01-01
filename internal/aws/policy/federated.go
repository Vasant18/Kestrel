package policy

import (
	"slices"
	"strings"
)

// The identity providers AWS lists as shared between organisations, with the
// claims of a token that say whose it is. A trust that holds none of them to a
// value lets in anyone who can get a token there. An issuer that is not listed
// is taken to be a provider of one organisation.
//
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html
var sharedIssuers = map[string][]string{
	"cognito-identity.amazonaws.com":                       {"aud"},
	"sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d": {roleSessionName},
	"agent.buildkite.com":                                  {"sub", "organization_id", "organization_slug", "pipeline_id", "cluster_id"},
	"oidc.codefresh.io":                                    {"sub"},
	"studio.datachain.ai/api":                              {"sub"},
	"token.actions.githubusercontent.com": {"sub", "job_workflow_ref", "repository", "repository_id",
		"repository_owner_id", "enterprise_id"},
	"oidc-configuration.audit-log.githubusercontent.com":                  {"sub"},
	"vstoken.actions.githubusercontent.com":                               {"sub"},
	"gitlab.com":                                                          {"sub", "namespace_id", "project_id"},
	"rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7": {"sub"},
	"rh-oidc.s3.us-east-1.amazonaws.com/23e3sd27sju1hoou6ohfs68vbno607tr": {"sub"},
	"rh-oidc.s3.us-east-1.amazonaws.com/23ne21h005qjl3n33d8dui5dlrmv2tmg": {"sub"},
	"rh-oidc.s3.us-east-1.amazonaws.com/24jrf12m5dj7ljlfb4ta2frhrcoadm26": {"sub"},
	"oidc.op1.openshiftapps.com/2f785sojlpb85i7402pk3qogugim5nfb":         {"sub"},
	"oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu":         {"sub"},
	"api.pulumi.com/oidc":                                                 {"aud"},
	"sandboxes.cloud":                                                     {"aud"},
	"scalr.io":                                                            {"sub"},
	"tokens.cloud.shisho.dev":                                             {"sub"},
	"app.terraform.io":                                                    {"sub"},
	"proidc.upbound.io":                                                   {"sub"},
	"oidc.vercel.com":                                                     {"aud"},
}

// Providers AWS knows by name, without one registered in the account, and the
// claims that say which app a token is for. Without them any app's token will do.
var builtInProviders = map[string][]string{
	"accounts.google.com":            {"aud", "oaud", "sub"},
	"cognito-identity.amazonaws.com": {"aud"},
	"graph.facebook.com":             {"app_id", "id"},
	"www.amazon.com":                 {"app_id", "user_id", "sub"},
}

// Claims AWS has a condition key for. Whoever asks for a token chooses, or may
// as well have, any value of one that does not say whose the token is. A key for
// another claim is absent from the request.
var claimKeys = map[string]bool{
	"sub": true, "aud": true, "oaud": true, "amr": true, "email": true, "app_id": true, "id": true, "user_id": true,
	"actor": true, "actor_id": true, "job_workflow_ref": true, "repository": true, "repository_id": true,
	"repository_owner_id": true, "workflow": true, "ref": true, "environment": true, "enterprise_id": true,
	"namespace_id": true, "project_id": true, "pipeline_source": true, "ref_protected": true, "runner_environment": true,
	"user_access_level": true, "user_email": true, "user_login": true,
	"organization_id": true, "organization_slug": true, "pipeline_id": true, "pipeline_slug": true, "cluster_id": true,
	"cluster_name": true, "build_branch": true,
}

// Claims that name who started a run, not whose repository it ran in: a bot is
// the same one everywhere, and a stranger's repository can have runs a given
// person starts. A trust held only to one of them is marked, not called open.
var personClaims = map[string]bool{
	"actor": true, "actor_id": true, "user_id": true, "user_login": true, "user_email": true,
}

const roleSessionName = "sts:rolesessionname"

// webAccess is what a trust policy gives to holders of web identity tokens.
type webAccess struct {
	subjects []string // "<issuer> <subject pattern>"
	stranger grant    // for someone with a token of their own at the provider
	open     bool     // nothing limits who that is
	unsure   bool     // it can not be told whether something does
}

// federated reads the web identity statements of a trust policy.
func federated(d *Document) webAccess {
	var out webAccess
	web := about(d, assumeWebIdentity)
	for i := range web.statements {
		s := &web.statements[i]
		if !s.allow || s.notPrincipal {
			continue
		}
		for _, provider := range s.principals.federated {
			issuer, builtIn := provider, false
			if _, after, ok := strings.Cut(provider, ":oidc-provider/"); ok {
				issuer = strings.TrimSuffix(after, "/")
			} else if strings.HasPrefix(provider, "arn:") {
				continue // SAML: there is no subject to join on
			} else {
				builtIn = builtInProviders[provider] != nil
			}
			if issuer == "" || strings.ContainsAny(issuer, " \t\r\n*?") || refused(&web, provider) {
				continue
			}
			prefix := strings.ToLower(issuer) + ":"
			for _, p := range subjectsOf(s, prefix+"sub") {
				out.subjects = append(out.subjects, issuer+" "+p)
			}
			claims := sharedIssuers[issuer]
			if builtIn {
				claims = builtInProviders[issuer]
			}
			if claims != nil {
				out.stranger = out.strangers(&web, s, provider, issuer, claims)
			}
		}
	}
	slices.Sort(out.subjects)
	out.subjects = slices.Compact(out.subjects)
	return out
}

// strangers judges one statement of a shared provider for someone of another
// organisation, and adds it to what the statements before give.
func (w *webAccess) strangers(web *Document, s *statement, provider, issuer string, claims []string) grant {
	prefix := strings.ToLower(issuer) + ":"
	tenant := func(key string) string {
		for _, c := range claims {
			if key == c && c == roleSessionName || key == prefix+c {
				return c
			}
		}
		return ""
	}
	for i := range s.conditions {
		c := &s.conditions[i]
		if claim := tenant(c.key); claim != "" && c.pins(issuer, claim) {
			return w.stranger
		}
	}
	// Nothing says whose token it has to be. What else the statement asks may
	// still keep a stranger out.
	got := grant{level: yes}
	var rest statement
	for i := range s.conditions {
		c := &s.conditions[i]
		claim, ofIssuer := strings.CutPrefix(c.key, prefix)
		switch {
		case ofIssuer && claimKeys[claim] && (!personClaims[claim] || tenant(c.key) != ""), c.key == roleSessionName:
			continue
		case ofIssuer:
			got = least(got, grant{maybe, []string{c.name}})
		default:
			r := request{who: actor{anonymous: true}, action: assumeWebIdentity}
			switch c.judge(&r) {
			case no:
				return w.stranger
			case maybe:
				got = least(got, grant{maybe, []string{c.name}})
			}
		}
		rest.conditions = append(rest.conditions, *c)
	}
	limit := rest.limit()
	for i := range web.statements {
		d := &web.statements[i]
		if d.allow || !d.principals.any && !slices.Contains(d.principals.federated, provider) {
			continue
		}
		for j := range d.conditions {
			got = least(got, grant{maybe, []string{"a Deny that depends on " + d.conditions[j].name}})
			limit.everyone, limit.unsure = false, true
		}
	}
	w.open = w.open || limit.everyone
	w.unsure = w.unsure || limit.unsure
	return most(w.stranger, got)
}

// pins reports whether a condition holds a claim to values of one organisation.
func (c *condition) pins(issuer, claim string) bool {
	switch c.operator {
	case "stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike":
	default:
		return false
	}
	// A claim a token may lack is not held by a condition that then passes.
	if (c.ifExists || c.set == "forallvalues") && claim != "sub" && claim != "aud" {
		return false
	}
	like := c.operator == "stringlike" || c.operator == "arnequals" || c.operator == "arnlike"
	return len(c.values) > 0 && !slices.ContainsFunc(c.values, func(v string) bool {
		return !tenantValue(issuer, claim, v, like)
	})
}

// The first part of a subject that says whose a token is. A provider with a form
// of its own for subjects can put something anyone picks in front.
var subjectStarts = map[string][]string{
	"token.actions.githubusercontent.com":   {"repo", "repository", "repository_owner", "repository_owner_id", "repository_id", "job_workflow_ref", "enterprise", "enterprise_id"},
	"vstoken.actions.githubusercontent.com": {"repo", "repository_owner", "repository_owner_id", "repository_id"},
	"gitlab.com":                            {"project_path", "namespace_path", "namespace_id", "project_id"},
	"agent.buildkite.com":                   {"organization"},
	"oidc.codefresh.io":                     {"account"},
	"app.terraform.io":                      {"organization"},
	"scalr.io":                              {"account"},
}

// tenantValue reports whether one value, or pattern when like is set, stays
// inside one organisation.
func tenantValue(issuer, claim, value string, like bool) bool {
	if strings.Contains(value, "${") {
		return false
	}
	wildcard := -1
	if like {
		wildcard = strings.IndexAny(value, "*?")
	}
	if wildcard < 0 {
		return value != ""
	}
	literal := value[:wildcard]
	switch claim {
	case "job_workflow_ref", "repository":
		return strings.Index(literal, "/") > 0 // the owner is whole
	case "sub":
	default:
		return false // an id or a name of one: a part of it names many
	}
	// The service accounts of a hosted cluster have the same names everywhere.
	if strings.Contains(issuer, "openshiftapps.com") || strings.HasPrefix(issuer, "rh-oidc.") {
		return false
	}
	if _, address, ok := strings.Cut(literal, "://"); ok {
		parts := strings.Split(address, "/")
		return len(parts) > 2 && parts[1] != "" // host, one whole part, more
	}
	key, rest, ok := strings.Cut(literal, ":")
	if starts := subjectStarts[issuer]; starts != nil && !slices.Contains(starts, key) {
		return false
	}
	// The value of the first part has to be whole.
	return ok && strings.IndexAny(rest, "/:") > 0
}

// subjectsOf gives the patterns a statement holds the token's subject to.
func subjectsOf(s *statement, key string) []string {
	for _, operator := range []string{"stringequals", "stringequalsignorecase", "stringlike"} {
		for i := range s.conditions {
			c := &s.conditions[i]
			if c.key != key || c.operator != operator {
				continue
			}
			out := make([]string, len(c.values))
			for j, v := range c.values {
				if strings.Contains(v, "${") {
					v = "*"
				}
				out[j] = v
			}
			return out
		}
	}
	return []string{"*"}
}

// refused reports whether a Deny without conditions shuts a provider out.
func refused(d *Document, provider string) bool {
	return slices.ContainsFunc(d.statements, func(s statement) bool {
		return !s.allow && !s.notPrincipal && len(s.conditions) == 0 &&
			(s.principals.any || slices.Contains(s.principals.federated, provider))
	})
}
