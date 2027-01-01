package graph

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// A small scan can ask for a great many links: a thousand workloads of one image
// with a thousand vulnerabilities are a million.
// Each kind of link has limits of its own, so that one does not starve another.
const (
	maxLinks    = 1_000_000  // edges added
	maxLinkWork = 20_000_000 // comparisons made
)

// linker counts what one kind of link adds and compares.
type linker struct {
	*Graph
	limit, links, work int // the edges allowed, and what is left
}

// add adds an edge unless the limit is reached.
func (l *linker) add(e model.Edge) bool {
	if l.links <= 0 {
		return false
	}
	l.links--
	l.AddEdge(e)
	return true
}

func (l *linker) try(n int) bool {
	if l.work < n {
		return false
	}
	l.work -= n
	return true
}

func (l *linker) warn(format string, args ...any) {
	l.limits = append(l.limits, fmt.Sprintf(format, args...))
}

// linkScans joins what two sources saw of the same thing and adds the edges that no
// source can see alone. The order matters: machines are joined before anything
// asks what a container's machine is. What a limit leaves out is in g.limits.
func linkScans(graph *Graph, links, work int) {
	limited := func(step func(*linker)) { step(&linker{graph, links, links, work}) }
	joinBy(graph, model.NodeMachine, model.PropInstanceID)
	joinBy(graph, model.NodeCluster, model.PropEndpoint)
	limited(linkExposure)
	linkRoutes(graph)
	limited(linkVulnerabilities)
	linkEscapes(graph)
	limited(linkServiceAccounts)
	limited(linkKeys)
	linkSources(graph)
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
func linkExposure(g *linker) {
	machines := map[string][]model.Node{} // of a cluster
	skipped := 0
	for _, e := range g.Out(model.InternetID, model.EdgeExposes) {
		n, _ := g.Node(e.To)
		if n.Type != model.NodeContainer && n.Type != model.NodeWorkload ||
			model.String(e.Properties, model.PropScope) != model.ScopeNetwork {
			continue
		}
		answer, machine, judged := reachable(g, n, e, machines)
		if !judged {
			skipped++
		}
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
	if skipped > 0 {
		g.warn("whether the internet reaches a published port was not worked out for %d containers and workloads: there are too many ports and machines", skipped)
	}
}

// linkRoutes marks what a load balancer on the internet sends traffic to. The
// workload itself has no public address, and its collector may have said so.
func linkRoutes(g *Graph) {
	behind := balancers(g)
	for _, n := range g.NodesOfType(model.NodeContainer, model.NodeWorkload) {
		if balancer := behind[n.ID]; balancer != "" && !model.Bool(n.Properties, model.PropExposed) {
			g.set(n.ID, model.PropExposed, true)
			g.set(n.ID, model.PropExposureReason, "behind "+balancer+", which the internet reaches")
		}
	}
}

// balancers gives, for every node that gets traffic from a load balancer the
// internet reaches, the name of the nearest one. One may send to another.
func balancers(g *Graph) map[string]string {
	behind := map[string]string{}
	type step struct{ id, balancer string }
	var queue []step
	for _, e := range g.Out(model.InternetID, model.EdgeExposes) {
		if model.String(e.Properties, model.PropScope) == model.ScopeInternet {
			queue = append(queue, step{e.To, g.Label(e.To)})
		}
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, e := range g.Out(at.id, model.EdgeRoutesTo) {
			if behind[e.To] == "" {
				behind[e.To] = at.balancer
				queue = append(queue, step{e.To, at.balancer})
			}
		}
	}
	return behind
}

func fromInternet(g *Graph, id string) bool {
	return slices.ContainsFunc(g.In(id, model.EdgeExposes), func(e model.Edge) bool {
		return model.String(e.Properties, model.PropScope) == model.ScopeInternet
	})
}

// reachable answers for all the machines a port is published on: yes when one
// lets it in, no when none does. judged is false when that was too much work.
func reachable(g *linker, n model.Node, e model.Edge, ofCluster map[string][]model.Node) (answer rules.Truth, machine string, judged bool) {
	machines := publishedOn(g, n, ofCluster)
	if len(machines) == 0 {
		return rules.Unknown, "", true
	}
	ports, known := hostPorts(model.Strings(e.Properties, model.PropPorts))
	known = known && !model.Bool(n.Properties, model.PropHostNetwork)
	for _, m := range machines {
		open := model.Strings(m.Properties, model.PropOpenPorts)
		if !g.try(1 + len(open)*(1+len(ports))) {
			return rules.Unknown, "", false
		}
		answer = max(answer, letsIn(m, open, ports, known))
	}
	machine = nameOf(machines[0], machines[0].ID)
	if len(machines) > 1 {
		machine = "no machine of the cluster"
	}
	return answer, machine, true
}

// publishedOn returns the machines a published port is open on: the container's
// own, or for a workload every machine of its cluster.
func publishedOn(g *linker, n model.Node, ofCluster map[string][]model.Node) []model.Node {
	machines := func(edges []model.Edge) (out []model.Node) {
		for _, e := range edges {
			if m, ok := g.Node(e.To); ok && m.Type == model.NodeMachine {
				out = append(out, m)
			}
		}
		return out
	}
	if n.Type == model.NodeContainer {
		return machines(g.Out(n.ID, model.EdgeRunsOn))
	}
	id := n.ID
	for range 4 { // namespace, cluster, and some room
		up := g.In(id, model.EdgeContains)
		if len(up) == 0 {
			return nil
		}
		id = up[0].From
		if c, _ := g.Node(id); c.Type == model.NodeCluster {
			if _, ok := ofCluster[id]; !ok {
				ofCluster[id] = machines(g.Out(id, model.EdgeContains))
			}
			return ofCluster[id]
		}
	}
	return nil
}

func letsIn(m model.Node, open []string, ports []rules.PortRange, known bool) rules.Truth {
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
	if rules.ReachesRange(open, ports) {
		return rules.Yes
	}
	return rules.No
}

// hostPorts reads the machine's side of "0.0.0.0:8081->80/tcp",
// "0.0.0.0:5000-5010->5000-5010/udp" and "tcp/30080". known is false when one
// could not be read.
func hostPorts(published []string) (ports []rules.PortRange, known bool) {
	for _, p := range published {
		text, protocol := p, ""
		if address, inside, ok := strings.Cut(p, "->"); ok {
			text = address[strings.LastIndexByte(address, ':')+1:]
			_, protocol, _ = strings.Cut(inside, "/")
		} else if before, number, ok := strings.Cut(p, "/"); ok {
			text, protocol = number, before
		}
		low, high, isRange := strings.Cut(text, "-")
		if !isRange {
			high = low
		}
		from, err1 := strconv.Atoi(low)
		to, err2 := strconv.Atoi(high)
		if err1 != nil || err2 != nil {
			return nil, false
		}
		ports = append(ports, rules.PortRange{From: from, To: to, Protocol: protocol})
	}
	return ports, len(ports) > 0
}

// linkVulnerabilities gives a workload without a scan of its own the result of
// its images. A scan that did not finish for one of them did not for the whole.
// The smallest results come first, so one huge image does not keep the others
// from being judged. A workload gets all of them or its result stays unknown.
func linkVulnerabilities(g *linker) {
	type user struct {
		id     string
		images []model.Edge
		found  int
	}
	perImage := map[string]int{}
	count := func(image string) int {
		n, ok := perImage[image]
		if !ok {
			n = len(g.Out(image, model.EdgeHasCVE))
			perImage[image] = n
		}
		return n
	}
	var users []user
	for _, n := range g.NodesOfType(model.NodeWorkload, model.NodeContainer, model.NodeFunction, model.NodeMachine) {
		u := user{id: n.ID, images: g.Out(n.ID, model.EdgeUsesImage)}
		if len(u.images) == 0 || model.String(n.Properties, model.PropCVEScan) != "" {
			continue
		}
		for _, use := range u.images {
			u.found += count(use.To)
		}
		users = append(users, u)
	}
	slices.SortStableFunc(users, func(a, b user) int { return cmp.Compare(a.found, b.found) })
	for i, u := range users {
		if u.found > g.links {
			g.warn("the vulnerabilities of %d workloads were not looked up: with those of the others there are more than %d", len(users)-i, g.limit)
			break
		}
		status := model.CVEScanOK
		for _, use := range u.images {
			image, _ := g.Node(use.To)
			s := model.String(image.Properties, model.PropCVEScan)
			if s != model.CVEScanOK && status != "" {
				status = s // "" when it was never scanned
			}
			for _, e := range g.Out(image.ID, model.EdgeHasCVE) {
				e.From = u.id
				g.add(e)
			}
		}
		if status != "" {
			g.set(u.id, model.PropCVEScan, status)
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
func linkServiceAccounts(g *linker) {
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
	via := map[string]any{model.PropVia: "workload identity"}
	for _, account := range identities {
		for _, subject := range model.Strings(account.Properties, model.PropOIDCSubjects) {
			full := !g.try(len(exact[subject]) + len(wild))
			if !full {
				trusting := slices.Clone(exact[subject])
				for _, w := range wild {
					if rules.Glob(w.pattern, subject) {
						trusting = append(trusting, w.node)
					}
				}
				for _, n := range trusting {
					if n.ID != account.ID && namesIdentity(account, n, subject) {
						full = full || !g.add(model.Edge{From: account.ID, To: n.ID, Type: model.EdgeCanAssume, Properties: via})
					}
				}
			}
			if full {
				g.warn("not every cloud identity that service accounts can take on was worked out: there are too many of both")
				return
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
func linkKeys(g *linker) {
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
			if !g.add(model.Edge{From: secret.ID, To: owner, Type: model.EdgeOpensSecret,
				Properties: map[string]any{model.PropVia: "access key " + id}}) {
				g.warn("not every key that was found was led to its owner: there are too many")
				return
			}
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
