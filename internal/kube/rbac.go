package kube

import (
	"cmp"
	"maps"
	"slices"
	"strings"
)

// The evaluation of role based access control. It is pure: roles and bindings
// in, what each subject may do out.

type policyRule struct {
	Verbs     []string `json:"verbs"`
	Groups    []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Names     []string `json:"resourceNames"`
}

type role struct {
	Metadata    meta         `json:"metadata"`
	Rules       []policyRule `json:"rules"`
	Aggregation *struct {
		Selectors []labelSelector `json:"clusterRoleSelectors"`
	} `json:"aggregationRule"`
}

type binding struct {
	Metadata meta `json:"metadata"`
	Role     struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []subject `json:"subjects"`
}

// subject is who a binding is about.
type subject struct {
	Kind      string `json:"kind"` // ServiceAccount, User or Group
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

const (
	kindAccount = "ServiceAccount"
	kindUser    = "User"
	kindGroup   = "Group"

	userAnonymous         = "system:anonymous"
	groupUnauthenticated  = "system:unauthenticated"
	groupAuthenticated    = "system:authenticated"
	groupAccounts         = "system:serviceaccounts"
	groupMasters          = "system:masters"
	accountUserPrefix     = "system:serviceaccount:"
	clusterAdminRole      = "cluster-admin"
	maxAggregationSources = 1000
)

// defaultBindings give every caller the right to find out what the server can
// do. They are in every cluster.
var defaultBindings = []string{"system:discovery", "system:basic-user", "system:public-info-viewer", "system:service-account-issuer-discovery"}

type policy struct {
	roles, clusterRoles           []role
	roleBindings, clusterBindings []binding
}

// grants is what a subject may do, in the whole cluster and in namespaces.
type grants struct {
	everywhere []policyRule
	in         map[string][]policyRule
	bindings   []string // "ClusterRoleBinding/name", "RoleBinding/namespace/name"
	// clusterAdmin: bound to the role cluster-admin for the whole cluster.
	clusterAdmin bool
	beyond       bool // has a binding that not every caller has
}

func (g *grants) merge(o *grants) {
	if o == nil {
		return
	}
	g.everywhere = append(g.everywhere, o.everywhere...)
	for ns, rules := range o.in {
		g.in[ns] = append(g.in[ns], rules...)
	}
	g.bindings = append(g.bindings, o.bindings...)
	g.clusterAdmin = g.clusterAdmin || o.clusterAdmin
	g.beyond = g.beyond || o.beyond
}

// matches reports whether a list of an RBAC rule covers a value.
func matches(list []string, value string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, value)
}

func matchesResource(list []string, resource string) bool {
	if matches(list, resource) {
		return true
	}
	_, sub, ok := strings.Cut(resource, "/")
	return ok && slices.Contains(list, "*/"+sub)
}

// allows reports whether the rules let the verb be used. name is one object;
// empty asks for every object, which a rule limited to names does not give.
func allows(rules []policyRule, verb, group, resource, name string) bool {
	return slices.ContainsFunc(rules, func(r policyRule) bool {
		return matches(r.Verbs, verb) && matches(r.Groups, group) && matchesResource(r.Resources, resource) &&
			(len(r.Names) == 0 || name != "" && slices.Contains(r.Names, name))
	})
}

// wildcard reports a rule that allows everything.
func wildcard(rules []policyRule) bool {
	return slices.ContainsFunc(rules, func(r policyRule) bool {
		return len(r.Names) == 0 && slices.Contains(r.Verbs, "*") && slices.Contains(r.Groups, "*") && slices.Contains(r.Resources, "*")
	})
}

// scope is where something is allowed: the whole cluster, or some namespaces.
type scope struct {
	cluster    bool
	namespaces []string // sorted; not set with cluster
}

func (s scope) any() bool { return s.cluster || len(s.namespaces) > 0 }

func (s scope) holds(namespace string) bool {
	return s.cluster || slices.Contains(s.namespaces, namespace)
}

func (s scope) union(o scope) scope {
	if s.cluster || o.cluster {
		return scope{cluster: true}
	}
	all := slices.Concat(s.namespaces, o.namespaces)
	slices.Sort(all)
	return scope{namespaces: slices.Compact(all)}
}

// some reports whether any rule, in the cluster or a namespace, lets the verb be
// used on the resource, on whatever objects.
func (g *grants) some(group, resource, verb string) bool {
	has := func(rules []policyRule) bool {
		return slices.ContainsFunc(rules, func(r policyRule) bool {
			return matches(r.Verbs, verb) && matches(r.Groups, group) && matchesResource(r.Resources, resource)
		})
	}
	if has(g.everywhere) {
		return true
	}
	for _, rules := range g.in {
		if has(rules) {
			return true
		}
	}
	return false
}

// where reports where one of the verbs may be used on every object of a
// resource.
func (g *grants) where(group, resource string, verbs ...string) scope {
	return g.whereNamed(group, resource, "", verbs...)
}

func (g *grants) whereNamed(group, resource, name string, verbs ...string) scope {
	check := func(rules []policyRule) bool {
		return slices.ContainsFunc(verbs, func(v string) bool { return allows(rules, v, group, resource, name) })
	}
	if check(g.everywhere) {
		return scope{cluster: true}
	}
	var out scope
	for _, ns := range slices.Sorted(maps.Keys(g.in)) {
		if check(g.in[ns]) {
			out.namespaces = append(out.namespaces, ns)
		}
	}
	return out
}

// clusterWide reports a right on a resource that has no namespace, which only a
// cluster role binding gives.
func (g *grants) clusterWide(group, resource string, verbs ...string) bool {
	return g.where(group, resource, verbs...).cluster
}

// subjects resolves the roles of every binding.
func (p policy) subjects() map[subject]*grants {
	clusterRoles := aggregate(p.clusterRoles)
	roles := map[[2]string][]policyRule{}
	for _, r := range p.roles {
		roles[[2]string{r.Metadata.Namespace, r.Metadata.Name}] = r.Rules
	}
	out := map[subject]*grants{}
	bind := func(b binding, namespace string) {
		var rules []policyRule
		switch b.Role.Kind {
		case "ClusterRole":
			rules = clusterRoles[b.Role.Name]
		case "Role":
			rules = roles[[2]string{namespace, b.Role.Name}]
		}
		name := "ClusterRoleBinding/" + b.Metadata.Name
		if namespace != "" {
			name = "RoleBinding/" + namespace + "/" + b.Metadata.Name
		}
		everyone := namespace == "" && b.Metadata.Name == b.Role.Name && slices.Contains(defaultBindings, b.Metadata.Name)
		for _, s := range b.Subjects {
			s, ok := normalise(s, namespace)
			if !ok {
				continue
			}
			g := out[s]
			if g == nil {
				g = &grants{in: map[string][]policyRule{}}
				out[s] = g
			}
			if namespace == "" {
				g.everywhere = append(g.everywhere, rules...)
				g.clusterAdmin = g.clusterAdmin || b.Role.Kind == "ClusterRole" && b.Role.Name == clusterAdminRole
			} else {
				g.in[namespace] = append(g.in[namespace], rules...)
			}
			g.bindings = append(g.bindings, name)
			g.beyond = g.beyond || !everyone
		}
	}
	for _, b := range p.clusterBindings {
		bind(b, "")
	}
	for _, b := range p.roleBindings {
		if b.Metadata.Namespace != "" {
			bind(b, b.Metadata.Namespace)
		}
	}
	return out
}

// normalise gives a subject one form: a service account written as a user is a
// service account.
func normalise(s subject, bindingNamespace string) (subject, bool) {
	switch s.Kind {
	case kindAccount:
		s.Namespace = cmp.Or(s.Namespace, bindingNamespace)
		return s, s.Name != "" && s.Namespace != ""
	case kindUser:
		if rest, ok := strings.CutPrefix(s.Name, accountUserPrefix); ok {
			ns, name, ok := strings.Cut(rest, ":")
			return subject{Kind: kindAccount, Namespace: ns, Name: name}, ok && ns != "" && name != ""
		}
		s.Namespace = ""
		return s, s.Name != ""
	case kindGroup:
		s.Namespace = ""
		return s, s.Name != ""
	}
	return s, false
}

// effective adds to a subject's own grants those of the groups it is always in.
func effective(all map[subject]*grants, s subject) *grants {
	out := &grants{in: map[string][]policyRule{}}
	out.merge(all[s])
	group := func(name string) { out.merge(all[subject{Kind: kindGroup, Name: name}]) }
	switch {
	case s.Kind == kindAccount:
		group(groupAccounts)
		group(groupAccounts + ":" + s.Namespace)
		group(groupAuthenticated)
	case s.Kind == kindUser && s.Name == userAnonymous:
		group(groupUnauthenticated)
	case s.Kind == kindUser:
		group(groupAuthenticated)
	}
	slices.Sort(out.bindings)
	out.bindings = slices.Compact(out.bindings)
	return out
}

// aggregate returns the rules of every cluster role, with what aggregation adds.
// The server writes them into the role itself, but not in the instant after a
// change.
func aggregate(all []role) map[string][]policyRule {
	byName := map[string]role{}
	for _, r := range all {
		byName[r.Metadata.Name] = r
	}
	out := map[string][]policyRule{}
	for name, r := range byName {
		rules := slices.Clone(r.Rules)
		seen := map[string]bool{name: true}
		queue := []role{r}
		for len(queue) > 0 && len(seen) < maxAggregationSources {
			next := queue[0]
			queue = queue[1:]
			if next.Aggregation == nil {
				continue
			}
			for _, o := range all {
				if !seen[o.Metadata.Name] && slices.ContainsFunc(next.Aggregation.Selectors, func(s labelSelector) bool { return selects(s, o.Metadata.Labels) }) {
					seen[o.Metadata.Name] = true
					rules = append(rules, o.Rules...)
					queue = append(queue, o)
				}
			}
		}
		out[name] = rules
	}
	return out
}

// selects judges a label selector. An empty one selects everything.
func selects(s labelSelector, labels map[string]string) bool {
	for k, v := range s.Labels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	for _, e := range s.Expressions {
		value, ok := labels[e.Key]
		switch e.Operator {
		case "In":
			if !ok || !slices.Contains(e.Values, value) {
				return false
			}
		case "NotIn":
			if ok && slices.Contains(e.Values, value) {
				return false
			}
		case "Exists":
			if !ok {
				return false
			}
		case "DoesNotExist":
			if ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// The ways an identity can give itself more rights.
const (
	viaWildcard  = "wildcard"
	viaBind      = "bind"
	viaEscalate  = "escalate"
	viaImperson  = "impersonate"
	viaSecrets   = "read-secrets"
	viaNodeProxy = "nodes-proxy"
	viaWebhooks  = "webhook-write"
	viaCSR       = "csr-approve"
	viaVolumes   = "persistentvolume-create"
	// These count only with a stronger service account in reach.
	viaPods  = "create-pods"
	viaExec  = "pods-exec"
	viaToken = "token-create"
)

var workloadResources = [][2]string{
	{"", "pods"}, {"", "replicationcontrollers"}, {"apps", "deployments"}, {"apps", "daemonsets"},
	{"apps", "statefulsets"}, {"apps", "replicasets"}, {"batch", "jobs"}, {"batch", "cronjobs"},
}

// abilities is what a subject's grants amount to by themselves. What depends on
// which service accounts there are is added when they are known.
type abilities struct {
	admin    bool
	own      bool // admin by its own rights, not by acting as somebody else
	methods  []string
	wildcard bool
	secrets  scope // may read every secret
	pods     scope // may create pods, or change what creates them
	exec     scope // may run programs in pods
}

func judge(g *grants, masters bool) abilities {
	var a abilities
	everything := wildcard(g.everywhere)
	a.wildcard = everything
	for _, rules := range g.in {
		a.wildcard = a.wildcard || wildcard(rules)
	}

	read := []string{"get", "list", "watch"}
	a.secrets = g.where("", "secrets", read...)
	for _, r := range workloadResources {
		verbs := []string{"create", "update", "patch"}
		if r[1] == "pods" && r[0] == "" {
			verbs = verbs[:1] // changing a pod can do no more than change its image
		}
		a.pods = a.pods.union(g.where(r[0], r[1], verbs...))
	}
	// Before 1.35 the verb get was enough to open a session over a websocket.
	for _, sub := range []string{"pods/exec", "pods/attach"} {
		a.exec = a.exec.union(g.where("", sub, "create", "get"))
	}
	a.exec = a.exec.union(g.where("", "pods/ephemeralcontainers", "update", "patch"))

	roleVerb := func(verb string) bool {
		return g.where(rbacGroup, "roles", verb).any() || g.where(rbacGroup, "clusterroles", verb).any()
	}
	bind, escalate := roleVerb("bind"), roleVerb("escalate")
	impersonate := g.where("", "users", "impersonate").any() || g.where("", "groups", "impersonate").any() ||
		g.where("", "serviceaccounts", "impersonate").any()
	proxy := g.clusterWide("", "nodes/proxy", "get", "create")
	webhooks := g.clusterWide(admitGroup, "validatingwebhookconfigurations", "create", "update", "patch") ||
		g.clusterWide(admitGroup, "mutatingwebhookconfigurations", "create", "update", "patch")
	csr := g.clusterWide("certificates.k8s.io", "certificatesigningrequests", "create") &&
		g.clusterWide("certificates.k8s.io", "certificatesigningrequests/approval", "update", "patch")
	volumes := g.clusterWide("", "persistentvolumes", "create")

	// What amounts to cluster-admin: everything; acting as any user or group,
	// system:masters among them; or binding any role, cluster-admin among them,
	// to oneself for the whole cluster.
	bindAdmin := g.whereNamed(rbacGroup, "clusterroles", clusterAdminRole, "bind").cluster &&
		g.clusterWide(rbacGroup, "clusterrolebindings", "create", "update", "patch")
	// Acting as any user or group, or as the one group that needs no rule.
	actAsAnyone := g.clusterWide("", "users", "impersonate") || g.clusterWide("", "groups", "impersonate") ||
		g.whereNamed("", "groups", groupMasters, "impersonate").cluster
	a.own = masters || everything || bindAdmin
	a.admin = a.own || actAsAnyone

	for _, m := range []struct {
		name string
		on   bool
	}{
		{viaWildcard, a.wildcard}, {viaBind, bind}, {viaEscalate, escalate}, {viaImperson, impersonate},
		{viaSecrets, a.secrets.any()}, {viaNodeProxy, proxy}, {viaWebhooks, webhooks}, {viaCSR, csr}, {viaVolumes, volumes},
	} {
		if m.on {
			a.methods = append(a.methods, m.name)
		}
	}
	// Someone who may do everything needs no list of ways.
	if everything {
		a.methods = []string{viaWildcard}
	}
	return a
}
