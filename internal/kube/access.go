package kube

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	// An identity that reads the secrets of more namespaces than this gets one
	// edge for all of them.
	maxStoreEdges = 200
	maxBindings   = 50
	// Identities times what each can reach grows with the square of a cluster.
	maxAccessEdges  = 200_000
	maxComparisons  = 20_000_000
	cloudGoogleIAM  = "//iam.googleapis.com/"
	cloudAWSService = ".amazonaws.com"
)

var rbacLists = []string{"roles", "rolebindings", "clusterroles", "clusterrolebindings"}

// principal is an identity with what access control lets it do.
type principal struct {
	subject   subject
	id        string
	account   *account // nil for a user or a group
	grants    *grants
	abilities abilities
	assumed   bool              // another identity can become it
	ways      map[string]bool   // found by looking at the others
	becomes   map[string]string // the identities it can become, by id, and how
}

// become records that a principal can turn into another.
func (p *principal) become(t *principal, how string) {
	t.assumed = true
	if _, ok := p.becomes[t.id]; !ok {
		p.becomes[t.id] = how
	}
}

func (s *scanner) subjectID(kind, name string) string {
	return model.ResourceID(model.NodeIdentity, model.SourceKubernetes, s.cluster+"/"+strings.ToLower(kind)+"/"+name)
}

// system reports a user or group that Kubernetes itself signs in as.
func systemSubject(s subject) bool {
	switch s.Name {
	case userAnonymous, groupUnauthenticated, groupAuthenticated, groupAccounts:
		return false
	case "kube-apiserver", "k3s-cloud-controller-manager": // components of a cluster
		return s.Kind == kindUser
	}
	return strings.HasPrefix(s.Name, "system:") && !strings.HasPrefix(s.Name, groupAccounts+":")
}

func identityKind(s subject) string {
	switch {
	case s.Kind == kindUser && s.Name == userAnonymous, s.Kind == kindGroup && s.Name == groupUnauthenticated:
		return model.IdentityEveryone
	case s.Kind == kindGroup && s.Name == groupAuthenticated:
		return model.IdentityAnySignedIn
	case s.Kind == kindGroup:
		return model.IdentityGroup
	}
	return model.IdentityUser
}

// principals lists every service account and every user and group a binding
// names.
func (s *scanner) principals(all map[subject]*grants) []*principal {
	var out []*principal
	for _, key := range slices.Sorted(maps.Keys(s.accounts)) {
		a := s.accounts[key]
		out = append(out, &principal{subject: subject{Kind: kindAccount, Namespace: a.namespace, Name: a.name}, id: a.id, account: a})
	}
	named := slices.SortedFunc(maps.Keys(all), func(a, b subject) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
	})
	for _, sub := range named {
		if sub.Kind == kindAccount || model.Short(sub.Name, 500) != sub.Name {
			continue
		}
		id := s.subjectID(sub.Kind, sub.Name)
		props := s.props(sub.Kind)
		props[model.PropIdentityKind] = identityKind(sub)
		props[model.PropKubeSystem] = systemSubject(sub)
		props[model.PropKubeDefaultAccount] = false
		// Kubernetes itself has no sign-in with a password.
		props[model.PropConsoleAccess] = false
		if systemSubject(sub) {
			props[model.PropExternal] = false
		}
		s.b.Add(model.Node{ID: id, Type: model.NodeIdentity, Label: sub.Name, Properties: props})
		s.b.Link(s.clusterNode(), model.EdgeContains, id, nil)
		out = append(out, &principal{subject: sub, id: id})
	}
	for _, p := range out {
		p.grants = effective(all, p.subject)
		p.abilities = judge(p.grants, p.subject.Kind == kindGroup && p.subject.Name == groupMasters)
		p.ways, p.becomes = map[string]bool{}, map[string]string{}
	}
	return out
}

// mayImpersonate reports whether the grants let an identity act as this one.
func mayImpersonate(g *grants, t subject) bool {
	switch t.Kind {
	case kindUser:
		return g.whereNamed("", "users", t.Name, "impersonate").cluster
	case kindGroup:
		return g.whereNamed("", "groups", t.Name, "impersonate").cluster
	}
	// A service account can also be named as the user it signs in as.
	return g.whereNamed("", "serviceaccounts", t.Name, "impersonate").holds(t.Namespace) ||
		g.whereNamed("", "users", accountUserPrefix+t.Namespace+":"+t.Name, "impersonate").cluster
}

func impersonates(g *grants) bool {
	return g.some("", "serviceaccounts", "impersonate") || g.some("", "users", "impersonate") || g.some("", "groups", "impersonate")
}

// actAsAdministrators makes an administrator of whoever can act as one: that
// takes one request.
func actAsAdministrators(all []*principal) {
	var admins []*principal
	for _, t := range all {
		if t.abilities.own {
			admins = append(admins, t)
		}
	}
	for _, p := range all {
		if p.abilities.own || !impersonates(p.grants) {
			continue
		}
		for _, t := range admins {
			if mayImpersonate(p.grants, t.subject) {
				p.abilities.admin = true
				p.become(t, "impersonate")
			}
		}
	}
}

// cloudAudience reports a token that a cloud takes for one of its identities.
func cloudAudience(audience string) bool {
	switch {
	case audience == "api://AzureADTokenExchange", audience == "api://AKSIdentityBinding":
		return true
	case strings.HasPrefix(strings.TrimPrefix(audience, "https:"), cloudGoogleIAM), strings.HasSuffix(audience, ".svc.id.goog"):
		return true
	}
	audience = strings.TrimSuffix(audience, ".cn")
	return strings.HasSuffix(audience, cloudAWSService) && (strings.HasPrefix(audience, "sts.") || strings.HasPrefix(audience, "pods.eks."))
}

// holdsCloud reports a workload with a token for a cloud identity.
func holdsCloud(w *scanned) bool {
	for audience := range w.facts.audience {
		if cloudAudience(audience) {
			return true
		}
	}
	return false
}

// strong reports an identity that is worth becoming.
func strong(p *principal) bool {
	if p.abilities.admin || len(p.abilities.methods) > 0 || len(p.ways) > 0 {
		return true
	}
	return p.account != nil && (p.account.cloud != "" || slices.ContainsFunc(p.account.holders, holdsCloud))
}

// usable reports a service account that running a program in one of its pods
// hands over: by a token of the cluster or of a cloud, or what the node gives it.
func usable(a *account) bool {
	return slices.ContainsFunc(a.holders, func(w *scanned) bool { return w.token || a.cloud != "" || holdsCloud(w) })
}

// climb finds the ways to a stronger identity. Whoever finds one is stronger
// than before, which may give others a way in turn, so each identity that turns
// out to be strong is looked at, once.
func (s *scanner) climb(all []*principal) {
	var actors, queue []*principal
	queued := map[*principal]bool{}
	for _, p := range all {
		g := p.grants
		if !p.abilities.admin && (p.abilities.pods.any() || p.abilities.exec.any() || impersonates(g) || g.some("", "serviceaccounts/token", "create")) {
			actors = append(actors, p)
		}
		if strong(p) {
			queue, queued[p] = append(queue, p), true
		}
	}
	// Acting as an account or a user with any rights of its own is worth an edge,
	// whether or not it is a way up.
	for _, p := range actors {
		if !impersonates(p.grants) {
			continue
		}
		for _, t := range all {
			worth := t.account == nil || t.grants.beyond || t.account.cloud != ""
			if t != p && worth && mayImpersonate(p.grants, t.subject) {
				p.become(t, "impersonate")
			}
		}
	}

	compared := 0
	for ; len(queue) > 0; queue = queue[1:] {
		t := queue[0]
		for _, p := range actors {
			if compared++; compared > maxComparisons {
				s.gaps.Say("access control has too many identities to follow every chain of escalation; some are left out")
				return
			}
			if p != t && s.reachesUp(p, t) && !queued[p] {
				queue, queued[p] = append(queue, p), true
			}
		}
	}
}

// reachesUp records the ways from p to the stronger t, and reports whether
// there is one.
func (s *scanner) reachesUp(p, t *principal) bool {
	found := false
	way := func(name, how string) {
		found, p.ways[name] = true, true
		p.become(t, how)
	}
	if mayImpersonate(p.grants, t.subject) {
		way(viaImperson, "impersonate")
	}
	if t.account == nil {
		return found
	}
	namespace := t.subject.Namespace
	if p.abilities.pods.holds(namespace) {
		way(viaPods, "creating pods that run as it")
	}
	if p.abilities.exec.holds(namespace) && usable(t.account) {
		way(viaExec, "running programs in its pods")
	}
	if p.grants.whereNamed("", "serviceaccounts/token", t.subject.Name, "create").holds(namespace) {
		way(viaToken, "creating tokens for it")
	}
	return found
}

// reach adds an edge of access control, up to a limit.
func (s *scanner) reach(from string, t model.EdgeType, to string, props map[string]any) {
	if s.reaches++; s.reaches == maxAccessEdges+1 {
		s.gaps.Say("access control allows more than %d links between identities and what they reach; the rest are left out", maxAccessEdges)
	}
	if s.reaches <= maxAccessEdges {
		s.b.Link(from, t, to, props)
	}
}

// access turns roles and bindings into properties of identities and edges.
func (s *scanner) access() {
	all := policy{
		roles: s.l.roles, clusterRoles: s.l.clusterRoles,
		roleBindings: s.l.roleBindings, clusterBindings: s.l.clusterBindings,
	}.subjects()
	principals := s.principals(all)
	actAsAdministrators(principals)
	s.climb(principals)
	for _, p := range principals {
		for _, way := range []string{viaImperson, viaPods, viaExec, viaToken} {
			if p.ways[way] && !slices.Contains(p.abilities.methods, way) {
				p.abilities.methods = append(p.abilities.methods, way)
			}
		}
		for _, to := range slices.Sorted(maps.Keys(p.becomes)) {
			s.reach(p.id, model.EdgeCanAssume, to, map[string]any{model.PropVia: p.becomes[to]})
		}
		s.writeAbilities(p)
		s.writeReads(p)
	}
}

// writeAbilities sets the properties of an identity. A right that was found is
// said. That one is not there is said only when every list that could show it
// was read.
func (s *scanner) writeAbilities(p *principal) {
	a, g := p.abilities, p.grants
	rbac := !slices.ContainsFunc(rbacLists, func(name string) bool { return !s.l.read[name] })
	// Which accounts there are, and what their pods hold, decide the ways that
	// lead through a service account.
	actsAsAccount := g.some("", "serviceaccounts", "impersonate") || g.some("", "users", "impersonate")
	tokens := g.some("", "serviceaccounts/token", "create")
	depends := actsAsAccount || tokens || a.pods.any() || a.exec.any()
	certain := rbac && (!depends || s.l.read["serviceaccounts"] && s.l.read["pods"])

	set := func(property string, on, sure bool) {
		if on || sure {
			s.b.Set(p.id, property, on)
		}
	}
	set(model.PropAdmin, a.admin, rbac && (!actsAsAccount || s.l.read["serviceaccounts"]))
	set(model.PropKubeWildcard, a.wildcard, rbac)
	set(model.PropKubeReadsSecrets, a.secrets.any(), rbac)
	set(model.PropKubeCreatesPods, a.pods.any(), rbac)
	set(model.PropKubeNodesProxy, g.clusterWide("", "nodes/proxy", "get", "create"), rbac)
	set(model.PropKubeClusterAdmin, g.clusterAdmin, rbac)
	set(model.PropKubeGrants, g.beyond, rbac)

	switch {
	case a.admin:
		// An administrator has nothing more to gain.
		s.b.Set(p.id, model.PropEscalates, false)
		s.b.Set(p.id, model.PropEscalation, []string{})
	default:
		set(model.PropEscalates, len(a.methods) > 0, certain)
		// A rule asks the list for one way. A list that may lack a way that could
		// not be looked for would pass that rule.
		lacksToken := tokens && !slices.Contains(a.methods, viaToken)
		if certain || len(a.methods) > 0 && !lacksToken {
			s.b.Set(p.id, model.PropEscalation, append([]string{}, a.methods...))
		}
	}

	if len(g.bindings) > 0 || rbac {
		list := make([]string, 0, len(g.bindings))
		for _, b := range g.bindings[:min(len(g.bindings), maxBindings)] {
			list = append(list, model.Short(b, 500))
		}
		s.b.Set(p.id, model.PropKubeBindings, list)
	}
	if p.account != nil && s.l.read["pods"] {
		s.b.Set(p.id, model.PropKubeUsedBy, p.account.used)
	}
	if a.admin {
		via := "every verb on every resource"
		switch {
		case g.clusterAdmin:
			via = "bound to cluster-admin"
		case !a.own:
			via = "can act as an administrator"
		case !wildcard(g.everywhere):
			via = "can give itself any right"
		}
		s.b.Link(p.id, model.EdgeControls, s.clusterNode(), map[string]any{model.PropVia: via})
	}
}

// writeReads adds the secrets an identity can read, for those that something or
// someone can hold.
func (s *scanner) writeReads(p *principal) {
	if p.account != nil && p.account.used == 0 && p.account.cloud == "" && !p.assumed {
		return
	}
	secrets := p.abilities.secrets
	if !secrets.any() {
		return
	}
	var namespaces []string
	for _, n := range s.l.namespaces {
		if secrets.holds(n.Metadata.Name) {
			namespaces = append(namespaces, n.Metadata.Name)
		}
	}
	slices.Sort(namespaces)
	if secrets.cluster && len(namespaces) > maxStoreEdges {
		s.b.Link(p.id, model.EdgeCanRead, s.clusterNode(), map[string]any{model.PropAllOf: string(model.NodeSecretStore), model.PropVia: "read secrets"})
		return
	}
	for _, n := range namespaces {
		s.reach(p.id, model.EdgeCanRead, s.secretStore(n), map[string]any{model.PropVia: "read secrets"})
	}
}
