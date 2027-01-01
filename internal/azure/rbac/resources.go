package rbac

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// data says whether the principal can read or change what a resource holds.
func (e *evaluator) data(r *Resource) (read, write grant) {
	keys := func(names ...string) grant {
		if r.LocalAuth != nil && !*r.LocalAuth {
			return grant{}
		}
		var best grant
		for _, n := range names {
			g := e.can(control(n), r.Keys)
			if g.level > no {
				g.via = "can list the access keys (" + g.via + ")"
			}
			best = best.or(g)
		}
		return best
	}
	switch r.Kind {
	case StorageAccount, Container:
		key := keys(listKeys, listSAS)
		return e.can(data(blobRead), r.ID).or(key), e.can(data(blobWrite), r.ID).or(key)
	case Vault:
		if !r.ByPolicy {
			return e.can(data("Microsoft.KeyVault/vaults/secrets/getSecret/action"), r.ID),
				e.can(data("Microsoft.KeyVault/vaults/secrets/setSecret/action"), r.ID)
		}
		for _, p := range r.Policies {
			if p.Principal != e.id {
				continue
			}
			has := func(name string) bool {
				return slices.ContainsFunc(p.Secrets, func(s string) bool { return strings.EqualFold(s, name) || strings.EqualFold(s, "all") })
			}
			if has("get") {
				read = grant{level: yes, via: "vault access policy"}
			}
			if has("set") {
				write = grant{level: yes, via: "vault access policy"}
			}
		}
		// Whoever may write the vault may give itself an access policy.
		own := e.can(control("Microsoft.KeyVault/vaults/accessPolicies/write"), r.ID).
			or(e.can(control("Microsoft.KeyVault/vaults/write"), r.ID))
		if own.level > no {
			own.via = "can write the vault's access policy (" + own.via + ")"
		}
		return read.or(own), write.or(own)
	case Cosmos:
		full := keys("Microsoft.DocumentDB/databaseAccounts/listKeys/action")
		return full.or(keys("Microsoft.DocumentDB/databaseAccounts/readonlykeys/action")), full
	case Disk:
		kind := "disks"
		if r.Type == model.NodeSnapshot {
			kind = "snapshots"
		}
		return e.can(control("Microsoft.Compute/"+kind+"/beginGetAccess/action"), r.ID), grant{}
	case Messaging:
		space := "Microsoft.ServiceBus"
		if strings.Contains(r.ID, "/providers/microsoft.eventhub/") {
			space = "Microsoft.EventHub"
		}
		key := keys(space + "/namespaces/authorizationRules/listKeys/action")
		receive, send := space+"/namespaces/messages/receive/action", space+"/namespaces/messages/send/action"
		return e.can(data(receive), r.ID).or(key), e.can(data(send), r.ID).or(key)
	case Registry:
		return e.can(control("Microsoft.ContainerRegistry/registries/pull/read"), r.ID),
			e.can(control("Microsoft.ContainerRegistry/registries/push/write"), r.ID)
	}
	return grant{}, grant{}
}

// become adds an edge for each identity the principal can take on through the
// resource.
func (e *evaluator) become(r *Resource, edges *edgeSet, p *Principal) {
	if r.Kind == ManagedIdentity {
		if r.Principal == "" || r.Principal == e.id {
			return
		}
		g := e.can(control(addCredential), r.ID)
		if g.level > no {
			g.via = "can add a federated credential (" + g.via + ")"
		}
		if attach := e.can(control(assignIdentity), r.ID); attach.level > no {
			var place grant
			// Somewhere to put it has to be creatable at a scope the principal
			// has a role at.
			for _, a := range e.mine {
				for _, name := range placesForIdentity {
					place = place.or(e.can(control(name), a.Scope))
				}
			}
			attach = attach.and(place)
			if attach.level > no {
				attach.via = "can attach the identity to a resource of its own"
				g = g.or(attach)
			}
		}
		edges.add(model.EdgeCanAssume, NodeID(r.Principal), g)
		return
	}
	if len(r.Holds) == 0 {
		return
	}
	var best grant
	for _, a := range codeRuns[r.Kind] {
		best = best.or(e.run(r, a))
	}
	for _, id := range r.Holds {
		if id == e.id {
			continue
		}
		g := best
		if r.Kind == ContainerGroup {
			// Deploying a group again starts new containers with its identities.
			write := e.run(r, control("Microsoft.ContainerInstance/containerGroups/write"))
			// One that was given to it is named in the request, which takes
			// the right to assign it.
			if resource, ok := r.Assigned[id]; ok {
				write = write.and(e.can(control(assignIdentity), resource))
			}
			g = g.or(write)
		}
		edges.add(model.EdgeCanAssume, NodeID(id), g)
	}
}

// run is the right to run a program on a resource through one action.
func (e *evaluator) run(r *Resource, a action) grant {
	g := e.can(a, r.ID)
	if g.level > no {
		g.via = "can run code on " + r.ID[strings.LastIndexByte(r.ID, '/')+1:] + " (" + a.name + ")"
	}
	return g
}

// cluster says whether the principal can take over a Kubernetes cluster.
func (e *evaluator) cluster(r *Resource) grant {
	var best grant
	if !r.Entra {
		// Without Entra ID the cluster knows no callers, so what Azure hands a
		// user is the administrator's.
		best = e.can(control("Microsoft.ContainerService/managedClusters/listClusterUserCredential/action"), r.ID)
		if best.level > no {
			best.via = "can get a user credential, which is the administrator's without Entra ID (" + best.via + ")"
		}
		if !r.NoRunCommand {
			g := e.can(control("Microsoft.ContainerService/managedClusters/runcommand/action"), r.ID)
			if g.level > no {
				g.via = "can run commands on the cluster (" + g.via + ")"
			}
			best = best.or(g)
		}
	}
	if r.LocalAccounts == nil || *r.LocalAccounts {
		g := e.can(control("Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action"), r.ID)
		if g.level > no {
			g.via = "can get the cluster's administrator credential (" + g.via + ")"
		}
		best = best.or(g)
	}
	if r.AzureRBAC {
		g := e.can(data("Microsoft.ContainerService/managedClusters/rbac.authorization.k8s.io/clusterrolebindings/write"), r.ID)
		if g.level > no {
			g.via = "can bind cluster roles (" + g.via + ")"
		}
		best = best.or(g)
	}
	return best
}

type reach struct {
	r *Resource
	g grant
}

type edgeSet struct {
	from  string
	edges map[[2]string]grant
}

func newEdges(from string) *edgeSet { return &edgeSet{from: from, edges: map[[2]string]grant{}} }

func (s *edgeSet) add(t model.EdgeType, to string, g grant) {
	if g.level == no {
		return
	}
	k := [2]string{string(t), to}
	s.edges[k] = s.edges[k].or(g)
}

// stores adds the edges to what can be read or written. When a principal
// reaches more than maxEach stores of a type, and that is all of them, one edge
// to the account stands for them.
func (s *edgeSet) stores(t model.EdgeType, all []reach, total map[model.NodeType]int, account string) {
	count := map[model.NodeType]int{}
	for _, r := range all {
		count[r.r.Type]++
	}
	for _, r := range all {
		typ := r.r.Type
		if count[typ] <= maxEach || count[typ] < total[typ] {
			s.add(t, r.r.Node, r.g)
			continue
		}
		// The one edge says as much as the least sure of them, or it would claim
		// more than was found.
		k := [2]string{string(t), account + "\x00" + string(typ)}
		if had := s.edges[k]; had.level == no || r.g.level < had.level {
			s.edges[k] = r.g
		}
	}
}

func (s *edgeSet) list() []model.Edge {
	var out []model.Edge
	for _, k := range slices.SortedFunc(maps.Keys(s.edges), func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	}) {
		g := s.edges[k]
		props := map[string]any{model.PropVia: model.Short(g.via, 300)}
		if g.level == maybe {
			props[model.PropConditional] = true
			props[model.PropCondition] = model.Short(g.condition, 500)
		}
		to, all, gathered := strings.Cut(k[1], "\x00")
		if gathered {
			props[model.PropAllOf] = all
		}
		out = append(out, model.Edge{From: s.from, To: to, Type: model.EdgeType(k[0]), Properties: props})
	}
	return out
}
