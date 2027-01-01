package gcp

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Types of principal, the values of gcp_principal_type.
const (
	typeUser      = "user"
	typeGroup     = "group"
	typeDomain    = "domain"
	typeAccount   = "serviceAccount"
	typeAgent     = "serviceAgent"
	typeFederated = "principal"
	typeEveryone  = "everyone"
	typeLimited   = "limited" // a service account behind the access scopes of a machine
)

// principal is who a member of a binding names.
type principal struct {
	member    string // as the policy writes it
	node      string // node id
	label     string
	kind      string // one of the types
	identity  string // identity_kind
	email     string // of a service account
	subject   string // "<issuer> <subject>" pattern of a GKE service account
	federated bool   // an identity of a pool that Kestrel can not map
	poolWide  bool   // every identity of the pool
	external  bool   // from outside: a consumer mail address or an identity pool
}

// Addresses that anyone can sign up for.
var consumerDomains = []string{"gmail.com", "googlemail.com"}

var (
	// The accounts Google's services use for themselves. Nobody else can hold
	// one. A project of anyone may be called "billing-system", so the form of
	// the name counts as much as the domain.
	serviceAgent = regexp.MustCompile(`^(service-(org-)?\d+@(gcp-sa-[a-z0-9-]+|[a-z0-9-]+-robot(-[a-z]+)?|[a-z0-9-]+-system|containerregistry|serverless-robot-prod)\.iam|\d+@cloudservices|[^@]+@system)\.gserviceaccount\.com$`)
	emailAddress = regexp.MustCompile(`^[A-Za-z0-9._%+'-]{1,128}@[A-Za-z0-9.-]{1,190}$`)
	domainName   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,190}$`)
	kubeName     = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	// <project>.svc.id.goog[namespace/name]
	kubeMember = regexp.MustCompile(`^([a-z0-9.:-]+\.svc\.id\.goog)\[([^/\]]+)/([^/\]]+)\]$`)
	poolMember = regexp.MustCompile(`^(principal|principalSet)://iam\.googleapis\.com/(?:projects/\d+/locations/global/workloadIdentityPools|locations/global/workforcePools)/([^/]+)/(.+)$`)
)

func serviceAccountNode(email string) string {
	// The API takes "-" for the project, so the id is the same for whoever
	// names the account.
	return model.ResourceID(model.NodeIdentity, model.SourceGCP, "//iam.googleapis.com/projects/-/serviceAccounts/"+strings.ToLower(email))
}

func memberNode(kind, name string) string {
	return model.ResourceID(model.NodeIdentity, model.SourceGCP, kind+":"+name)
}

// parseMember reads one member. ok is false for a form that is not understood.
func parseMember(m, project, number string) (p principal, ok bool) {
	p.member = m
	switch m {
	case "allUsers":
		p.kind, p.identity, p.label, p.node = typeEveryone, model.IdentityEveryone, "Anyone on the internet", model.ResourceID(model.NodeIdentity, model.SourceGCP, m)
		return p, true
	case "allAuthenticatedUsers":
		p.kind, p.identity, p.label, p.node = typeEveryone, model.IdentityAnySignedIn, "Any Google account", model.ResourceID(model.NodeIdentity, model.SourceGCP, m)
		return p, true
	}
	if found := poolMember.FindStringSubmatch(m); found != nil {
		return poolPrincipal(p, found[1] == "principalSet", found[2], found[3])
	}
	kind, name, cut := strings.Cut(m, ":")
	if !cut {
		return p, false
	}
	switch kind {
	case "user", "group", "serviceAccount":
		if kind == "serviceAccount" {
			if found := kubeMember.FindStringSubmatch(name); found != nil {
				if !kubeName.MatchString(found[2]) || !kubeName.MatchString(found[3]) {
					return p, false
				}
				return kubePrincipal(p, found[1], found[2], found[3]), true
			}
		}
		if !emailAddress.MatchString(name) {
			return p, false
		}
		email := strings.ToLower(name)
		p.label = email
		_, domain, _ := strings.Cut(email, "@")
		switch kind {
		case "user":
			p.kind, p.identity, p.node = typeUser, model.IdentityUser, memberNode(typeUser, email)
			p.external = slices.Contains(consumerDomains, domain)
		case "group":
			p.kind, p.identity, p.node = typeGroup, model.IdentityGroup, memberNode(typeGroup, email)
		default:
			p.kind, p.identity, p.node, p.email = typeAccount, model.IdentityServiceAccount, serviceAccountNode(email), email
			if serviceAgent.MatchString(email) {
				p.kind, p.identity = typeAgent, model.IdentityService
			}
		}
		return p, true
	case "domain":
		if !domainName.MatchString(name) {
			return p, false
		}
		name = strings.ToLower(name)
		p.kind, p.identity, p.label, p.node = typeDomain, model.IdentityGroup, "everyone at "+name, memberNode(typeDomain, name)
		return p, true
	}
	return p, false
}

func kubePrincipal(p principal, pool, namespace, name string) principal {
	p.subject = pool + " system:serviceaccount:" + namespace + ":" + name
	p.kind, p.identity = typeFederated, model.IdentityServiceAccount
	p.label = model.Short("Kubernetes service account "+namespace+"/"+name+" of "+pool, 300)
	p.node = memberNode(typeFederated, p.subject)
	return p
}

// poolPrincipal reads an identity of a workload or workforce identity pool. The
// pools of GKE map to Kubernetes service accounts.
func poolPrincipal(p principal, set bool, pool, rest string) (principal, bool) {
	if strings.HasSuffix(pool, ".svc.id.goog") && domainName.MatchString(strings.ReplaceAll(pool, ":", ".")) {
		parts := strings.Split(rest, "/")
		switch {
		case !set && len(parts) == 5 && parts[0] == "subject" && parts[1] == "ns" && parts[3] == "sa" &&
			kubeName.MatchString(parts[2]) && kubeName.MatchString(parts[4]):
			return kubePrincipal(p, pool, parts[2], parts[4]), true
		case set && len(parts) == 2 && parts[0] == "namespace" && kubeName.MatchString(parts[1]):
			return kubePrincipal(p, pool, parts[1], "*"), true
		case set && rest == "*":
			return kubePrincipal(p, pool, "*", "*"), true
		}
	}
	p.kind, p.identity, p.federated, p.external = typeFederated, model.IdentityServiceAccount, true, true
	p.poolWide = set && rest == "*"
	p.label = model.Short("pool "+pool+": "+rest, 300)
	p.node = memberNode(typeFederated, model.Short(p.member, 1000))
	return p, true
}

// convenience reads the names Cloud Storage uses for who has a basic role.
func convenience(m string) (role, project string, ok bool) {
	kind, project, ok := strings.Cut(m, ":")
	if !ok {
		return "", "", false
	}
	switch kind {
	case "projectOwner":
		return roleOwner, project, true
	case "projectEditor":
		return roleEditor, project, true
	case "projectViewer":
		return roleViewer, project, true
	}
	return "", "", false
}
