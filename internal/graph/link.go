package graph

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Link joins what two sources saw of the same thing and adds the edges that no
// source can see alone. The order matters: machines are joined before anything
// asks what a container's machine is.
func Link(g *Graph) {
	joinBy(g, model.NodeMachine, model.PropInstanceID)
	joinBy(g, model.NodeCluster, model.PropEndpoint)
	linkExposure(g)
	linkVulnerabilities(g)
	linkEscapes(g)
	linkServiceAccounts(g)
	linkKeys(g)
	linkSources(g)
}

// joinBy makes the nodes of a type with the same value of a property one node,
// under the id a cloud gave it when there is one.
func joinBy(g *Graph, t model.NodeType, property string) {
	same := map[string][]string{}
	for _, n := range g.NodesOfType(t) {
		if v := model.String(n.Properties, property); v != "" {
			same[v] = append(same[v], n.ID)
		}
	}
	for _, ids := range same {
		slices.SortFunc(ids, func(a, b string) int {
			return cmp.Or(cmp.Compare(idRank(a), idRank(b)), cmp.Compare(a, b))
		})
		for _, id := range ids[1:] {
			g.join(ids[0], id)
		}
	}
}

func idRank(id string) int {
	switch model.ResourceKind(id) {
	case model.SourceAWS, model.SourceAzure, model.SourceGCP:
		return 0
	case model.SourceKubernetes:
		return 1
	}
	return 2
}

// linkExposure settles what Docker and Kubernetes can not know: whether a port
// they publish on a cloud machine is let in from the internet.
func linkExposure(g *Graph) {
	for _, e := range g.Out(model.InternetID, model.EdgeExposes) {
		n, _ := g.Node(e.To)
		if n.Type != model.NodeContainer && n.Type != model.NodeWorkload ||
			model.String(e.Properties, model.PropScope) != model.ScopeNetwork {
			continue
		}
		answer, machine := reachable(g, n, e)
		switch answer {
		case rules.Yes:
			e.Properties = map[string]any{
				model.PropPorts: model.Strings(e.Properties, model.PropPorts),
				model.PropScope: model.ScopeInternet,
			}
			g.AddEdge(e)
		case rules.No:
			g.removeEdge(keyOf(e))
			// A load balancer may still lead to it.
			if len(g.In(n.ID, model.EdgeExposes, model.EdgeRoutesTo)) == 0 {
				g.set(n.ID, model.PropExposed, false)
				g.set(n.ID, model.PropExposureReason, "published, but "+machine+" does not let the internet reach the port")
			}
		}
	}
}

// reachable answers for all the machines a port is published on: yes when one
// lets it in, no when none does.
func reachable(g *Graph, n model.Node, e model.Edge) (answer rules.Truth, machine string) {
	machines := publishedOn(g, n)
	if len(machines) == 0 {
		return rules.Unknown, ""
	}
	ports, known := hostPorts(model.Strings(e.Properties, model.PropPorts))
	for _, m := range machines {
		answer = max(answer, letsIn(m, ports, known && !model.Bool(n.Properties, model.PropHostNetwork)))
	}
	machine = nameOf(machines[0], machines[0].ID)
	if len(machines) > 1 {
		machine = "no machine of the cluster"
	}
	return answer, machine
}

// publishedOn returns the machines a published port is open on: the container's
// own, or for a workload every machine of its cluster.
func publishedOn(g *Graph, n model.Node) []model.Node {
	var out []model.Node
	machine := func(id string) {
		if m, ok := g.Node(id); ok && m.Type == model.NodeMachine {
			out = append(out, m)
		}
	}
	if n.Type == model.NodeContainer {
		for _, e := range g.Out(n.ID, model.EdgeRunsOn) {
			machine(e.To)
		}
		return out
	}
	id := n.ID
	for range 4 { // namespace, cluster, and some room
		up := g.In(id, model.EdgeContains)
		if len(up) == 0 {
			return nil
		}
		id = up[0].From
		if c, _ := g.Node(id); c.Type == model.NodeCluster {
			for _, e := range g.Out(id, model.EdgeContains) {
				machine(e.To)
			}
			return out
		}
	}
	return nil
}

func letsIn(m model.Node, ports []int, known bool) rules.Truth {
	exposed, ok := model.KnownBool(m.Properties, model.PropExposed)
	switch {
	case !ok:
		return rules.Unknown
	case !exposed:
		return rules.No
	case !known:
		return rules.Unknown
	}
	if _, ok := m.Properties[model.PropOpenPorts]; !ok {
		return rules.Unknown
	}
	if rules.Reaches(model.Strings(m.Properties, model.PropOpenPorts), ports) {
		return rules.Yes
	}
	return rules.No
}

// hostPorts reads the machine's side of "0.0.0.0:8081->80/tcp" and "tcp/30080".
// known is false when one could not be read.
func hostPorts(published []string) (ports []int, known bool) {
	for _, p := range published {
		text := p
		if address, _, ok := strings.Cut(p, "->"); ok {
			text = address[strings.LastIndexByte(address, ':')+1:]
		} else if _, number, ok := strings.Cut(p, "/"); ok {
			text = number
		}
		n, err := strconv.Atoi(text)
		if err != nil {
			return nil, false
		}
		ports = append(ports, n)
	}
	return ports, len(ports) > 0
}

// linkVulnerabilities gives a workload without a scan of its own the result of
// its images. A scan that did not finish for one of them did not for the whole.
func linkVulnerabilities(g *Graph) {
	for _, n := range g.NodesOfType(model.NodeWorkload, model.NodeContainer, model.NodeFunction, model.NodeMachine) {
		images := g.Out(n.ID, model.EdgeUsesImage)
		if len(images) == 0 || model.String(n.Properties, model.PropCVEScan) != "" {
			continue
		}
		status := model.CVEScanOK
		for _, use := range images {
			image, _ := g.Node(use.To)
			s := model.String(image.Properties, model.PropCVEScan)
			if s != model.CVEScanOK && status != "" {
				status = s // "" when it was never scanned
			}
			for _, e := range g.Out(image.ID, model.EdgeHasCVE) {
				e.From = n.ID
				g.AddEdge(e)
			}
		}
		if status != "" {
			g.set(n.ID, model.PropCVEScan, status)
		}
	}
}

// linkEscapes adds an edge from a container to the machine it can take over.
// Sharing the host's process namespace is a weakness but not enough by itself.
func linkEscapes(g *Graph) {
	for _, n := range g.NodesOfType(model.NodeContainer, model.NodeWorkload) {
		via := escape(g, n)
		if via == "" {
			continue
		}
		for _, e := range g.Out(n.ID, model.EdgeRunsOn) {
			g.AddEdge(model.Edge{From: n.ID, To: e.To, Type: model.EdgeCanEscape, Properties: map[string]any{model.PropVia: via}})
		}
	}
}

func escape(g *Graph, n model.Node) string {
	if model.Bool(n.Properties, model.PropPrivileged) {
		return "privileged"
	}
	for _, e := range g.Out(n.ID, model.EdgeMounts) {
		path := g.Label(e.To)
		if sensitive(g, e) && (model.Bool(e.Properties, model.PropReadWrite) || strings.HasSuffix(path, ".sock")) {
			return "mounts " + path
		}
	}
	return ""
}

// sensitive prefers what the mount says over what the path says: the same path
// can be harmless when one container mounts it read-only.
func sensitive(g *Graph, mount model.Edge) bool {
	if v, ok := model.KnownBool(mount.Properties, model.PropSensitive); ok {
		return v
	}
	n, _ := g.Node(mount.To)
	return model.Bool(n.Properties, model.PropSensitive)
}

// linkServiceAccounts connects a cluster's service accounts to the cloud
// identities that trust them.
func linkServiceAccounts(g *Graph) {
	type trust struct {
		pattern string
		node    model.Node
	}
	exact := map[string][]model.Node{}
	var wild []trust
	identities := g.NodesOfType(model.NodeIdentity)
	for _, n := range identities {
		for _, p := range model.Strings(n.Properties, model.PropFederatedSubjects) {
			if strings.ContainsAny(p, "*?") {
				wild = append(wild, trust{p, n})
			} else {
				exact[p] = append(exact[p], n)
			}
		}
	}
	for _, account := range identities {
		for _, subject := range model.Strings(account.Properties, model.PropOIDCSubjects) {
			trusting := slices.Clone(exact[subject])
			for _, w := range wild {
				if rules.Glob(w.pattern, subject) {
					trusting = append(trusting, w.node)
				}
			}
			for _, n := range trusting {
				if n.ID != account.ID && namesIdentity(account, n, subject) {
					g.AddEdge(model.Edge{From: account.ID, To: n.ID, Type: model.EdgeCanAssume,
						Properties: map[string]any{model.PropVia: "workload identity"}})
				}
			}
		}
	}
}

// namesIdentity reports whether the service account names the identity, where
// the cloud gives out a token only then: a role in EKS without Pod Identity, and
// any identity in Azure.
func namesIdentity(account, identity model.Node, subject string) bool {
	switch model.ResourceKind(identity.ID) {
	case model.SourceAWS:
		if strings.HasPrefix(subject, "endpoint:") {
			return true
		}
	case model.SourceAzure:
	default:
		return true
	}
	named := model.String(account.Properties, model.PropCloudIdentity)
	return named != "" && strings.EqualFold(named, model.String(identity.Properties, model.PropSignInName))
}

// linkKeys leads from a key found in a variable, a file or code to its owner.
// Only the public id of the key is compared.
func linkKeys(g *Graph) {
	owners := map[string][]string{}
	for _, key := range g.NodesOfType(model.NodeAccessKey) {
		id := model.String(key.Properties, model.PropKeyID)
		active, known := model.KnownBool(key.Properties, model.PropActive)
		if id == "" || known && !active {
			continue
		}
		for _, e := range g.In(key.ID, model.EdgeHasKey) {
			owners[id] = append(owners[id], e.From)
		}
	}
	for _, secret := range g.NodesOfType(model.NodeSecret) {
		id := model.String(secret.Properties, model.PropKeyID)
		if id == "" {
			continue
		}
		for _, owner := range owners[id] {
			g.AddEdge(model.Edge{From: secret.ID, To: owner, Type: model.EdgeOpensSecret,
				Properties: map[string]any{model.PropVia: "access key " + id}})
		}
	}
}

// linkSources leads from an image to the repository its label names.
func linkSources(g *Graph) {
	for _, image := range g.NodesOfType(model.NodeImage) {
		repo := model.String(image.Properties, model.PropSourceRepo)
		if repo == "" {
			continue
		}
		id := model.RepositoryNodeID(repo)
		g.AddNode(model.Node{ID: id, Type: model.NodeRepository, Label: repo, Properties: map[string]any{model.PropStub: true}})
		g.AddEdge(model.Edge{From: image.ID, To: id, Type: model.EdgeBuiltFrom})
	}
}
