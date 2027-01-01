package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// An identity that reaches more stores of one type than this, and all there are,
// gets one edge to the account for them. Databases never do: the account has
// database servers that are not given here, and the graph would take the edge to
// mean them too.
const maxStores = 200

type evaluator struct {
	in         Input
	partition  string
	out        *collector
	identities []*Identity // in order of node id
	roles      []*Identity
	targets    []target
	total      map[model.NodeType]int // targets of the account itself, by type
	keys       map[string]Resource
	services   map[string][]*Identity // roles by the service that may assume them
	found      *memo
	admins     map[string]answer
	strong     map[string]bool
}

// Evaluate works out what follows from the policies that were read. It sends
// nothing, changes nothing it is given, and the same input gives the same result.
func Evaluate(in Input) Result {
	e := &evaluator{
		in: in, partition: cmp.Or(in.Partition, "aws"), out: newCollector(),
		keys: map[string]Resource{}, services: map[string][]*Identity{},
		admins: map[string]answer{}, strong: map[string]bool{}, found: newMemo(), total: map[model.NodeType]int{},
	}
	for i := range in.Identities {
		e.identities = append(e.identities, &in.Identities[i])
	}
	slices.SortStableFunc(e.identities, func(a, b *Identity) int { return cmp.Compare(a.Node, b.Node) })
	for _, id := range e.identities {
		if id.Kind == model.IdentityRole {
			e.roles = append(e.roles, id)
		}
	}
	resources := slices.Clone(in.Resources)
	slices.SortStableFunc(resources, func(a, b Resource) int { return cmp.Compare(a.Node, b.Node) })
	for _, r := range resources {
		e.targets = append(e.targets, uses(r))
		if r.Type == model.NodeKey {
			e.keys[r.Node] = r
		}
	}
	for _, role := range e.roles {
		for _, service := range trustedServices(role) {
			e.services[service] = append(e.services[service], role)
		}
		if poolRole(role) {
			e.services[cognitoPool] = append(e.services[cognitoPool], role)
		}
	}
	for i := range e.targets {
		if e.own(&e.targets[i]) {
			e.total[e.targets[i].Type]++
		}
	}
	e.rights()
	e.findStrong()
	e.escalations()
	e.trust()
	for i := range e.targets {
		e.shared(&e.targets[i])
	}
	e.access()
	if e.found.cut {
		e.out.warnings["aws: some policies name more resources than were tried, so some access is marked conditional"] = true
	}
	return e.out.result()
}

// trustedServices names the services that may assume a role, without the domain.
func trustedServices(role *Identity) []string {
	if role.Trust == nil || serviceLinked(role) {
		return nil
	}
	var out []string
	for _, s := range about(role.Trust, assumeRole).statements {
		if !s.allow {
			continue
		}
		for _, p := range s.principals.service {
			name := strings.TrimSuffix(strings.TrimSuffix(p, ".cn"), ".amazonaws.com")
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// poolRole reports whether the users of a Cognito identity pool may take the role.
func poolRole(role *Identity) bool {
	return role.Trust != nil && !serviceLinked(role) && slices.ContainsFunc(role.Trust.statements, func(s statement) bool {
		return s.allow && slices.Contains(s.principals.federated, "cognito-identity.amazonaws.com")
	})
}

// runners are the roles code of a service may run under.
func (e *evaluator) runners(service string) []*Identity { return e.services[service] }

// Services that use a role themselves and hand its credentials to nobody. Any
// other may run code under it or give it to a person or a device, also one that
// is not known here.
var awsOnly = map[string]bool{
	"access-analyzer": true, "application-autoscaling": true, "autoscaling": true, "backup": true, "cloudtrail": true,
	"compute-optimizer": true, "config": true, "delivery.logs": true, "dlm": true, "elasticloadbalancing": true,
	"guardduty": true, "inspector2": true, "logs": true, "macie": true, "monitoring.rds": true, "organizations": true,
	"securityhub": true, "support": true, "trustedadvisor": true, "vpc-flow-logs": true,
}

// holdable reports whether a machine, workload, function, person or outside
// account can hold the identity. A role only a service like a backup uses is not.
func holdable(id *Identity) bool {
	if id.Kind == model.IdentityGroup || serviceLinked(id) {
		return false
	}
	if id.Kind != model.IdentityRole || id.Trust == nil {
		return true
	}
	for _, s := range id.Trust.statements {
		if !s.allow {
			continue
		}
		if s.principals.any || s.notPrincipal || len(s.principals.aws) > 0 || len(s.principals.federated) > 0 {
			return true
		}
	}
	return slices.ContainsFunc(trustedServices(id), func(name string) bool { return !awsOnly[name] })
}

// reached is what one identity can do to one store.
type reached struct {
	t    *target
	vias []string
	got  []grant
}

// access draws what each identity can read and change.
func (e *evaluator) access() {
	account := model.ResourceID(model.NodeAccount, model.SourceAWS, e.in.Account)
	for _, id := range e.identities {
		if !holdable(id) {
			continue
		}
		who := actorOf(id, e.in.Account)
		sc := e.scopeOf(id)
		var read, write []reached
		for i := range e.targets {
			t := &e.targets[i]
			if t.Policy == nil && !t.Unread && !may(id, t.service) {
				continue
			}
			sc.attached, sc.unread, sc.delegated = t.Policy, t.Unread, t.service == "kms"
			for _, side := range []struct {
				uses []use
				to   *[]reached
			}{{t.read, &read}, {t.write, &write}} {
				found := reached{t: t}
				reading := side.to == &read
				var key grant
				asked := false
				for _, u := range side.uses {
					g := e.try(sc, t, who, u)
					if g.level != no && reading && t.underKey() {
						if !asked {
							key, asked = e.decrypt(sc, t, who), true
						}
						g = least(g, key)
					}
					if g.level != no {
						found.vias, found.got = append(found.vias, u.action), append(found.got, g)
					}
				}
				if len(found.got) > 0 {
					*side.to = append(*side.to, found)
				}
			}
		}
		e.draw(id.Node, model.EdgeCanRead, account, read)
		e.draw(id.Node, model.EdgeCanWrite, account, write)
	}
}

// draw writes the edges of one kind from an identity. When it reaches more than
// maxStores of one type, and that is all of them, one edge to the account stands
// for them.
func (e *evaluator) draw(from string, kind model.EdgeType, account string, stores []reached) {
	count := map[model.NodeType]int{}
	sure := map[model.NodeType]bool{}
	for _, s := range stores {
		if e.own(s.t) {
			certain := slices.ContainsFunc(s.got, func(g grant) bool { return g.level == yes })
			sure[s.t.Type] = certain && (count[s.t.Type] == 0 || sure[s.t.Type])
			count[s.t.Type]++
		}
	}
	for _, s := range stores {
		k := edgeKey{from: from, to: s.t.Node, kind: kind}
		all := e.own(s.t) && s.t.Type != model.NodeDatabase && count[s.t.Type] > maxStores && count[s.t.Type] == e.total[s.t.Type]
		if all {
			k.to, k.allOf = account, s.t.Type
		}
		for i, g := range s.got {
			// The one edge is as sure as the least sure of those it stands for.
			if all && !sure[s.t.Type] {
				g.level = maybe
			}
			e.out.record(k, s.vias[i], g)
		}
	}
}

// own reports whether a store belongs to the account that is judged.
func (e *evaluator) own(t *target) bool { return cmp.Or(t.Account, e.in.Account) == e.in.Account }
