package sensor

import (
	"fmt"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Blast radius tags.
const (
	TagExposed        = "INTERNET_EXPOSED"
	TagRoot           = "ROOT"
	TagPrivileged     = "PRIVILEGED"
	TagSensitiveMount = "SENSITIVE_MOUNT"
	TagSecrets        = "SECRETS_IN_ENV"
	TagCVEsUnknown    = "CVES_UNKNOWN"
	TagNotScanned     = "NOT_IN_LAST_SCAN"
	TagReachesData    = "CAN_REACH_DATA"
	TagAdminAccount   = "CAN_ADMIN_ACCOUNT"
	TagEscapes        = "CAN_ESCAPE_TO_HOST"
	tagCriticalCVEs   = "%d_CRITICAL_CVES"
)

var dataStores = []model.NodeType{model.NodeBucket, model.NodeDatabase, model.NodeQueue, model.NodeSecretStore}

// blastRadius gives the tags of every container the scan knows, by container
// id, and the name of those that are part of a workload.
func blastRadius(nodes []model.Node, edges []model.Edge) (tags map[string][]string, names map[string]string) {
	sensitiveNode := map[string]bool{}
	for _, n := range nodes {
		if n.Type == model.NodeHostPath && model.Bool(n.Properties, model.PropSensitive) {
			sensitiveNode[n.ID] = true
		}
	}
	exposed := map[string]bool{}
	mounted := map[string]bool{}
	secrets := map[string]bool{}
	escapes := map[string]bool{}
	critical := map[string]map[string]bool{} // container node -> CVE nodes
	for _, e := range edges {
		switch e.Type {
		case model.EdgeExposes:
			exposed[e.To] = true
		case model.EdgeMounts:
			if model.Bool(e.Properties, model.PropSensitive) || sensitiveNode[e.To] {
				mounted[e.From] = true
			}
		case model.EdgeHasSecret:
			secrets[e.From] = true
		case model.EdgeCanEscape:
			escapes[e.From] = true
		case model.EdgeHasCVE:
			if model.String(e.Properties, model.PropSeverity) == model.SeverityCritical {
				if critical[e.From] == nil {
					critical[e.From] = map[string]bool{}
				}
				critical[e.From][e.To] = true
			}
		}
	}
	data, admin := reach(nodes, edges)

	tags, names = map[string][]string{}, map[string]string{}
	for _, n := range nodes {
		var ids []string
		switch n.Type {
		case model.NodeContainer:
			ids = []string{model.ContainerIDFromNode(n.ID)}
		case model.NodeWorkload:
			ids = model.Strings(n.Properties, model.PropContainerIDs)
		}
		ids = slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == "" })
		if len(ids) == 0 {
			continue
		}
		own := []string{}
		add := func(on bool, tag string) {
			if on {
				own = append(own, tag)
			}
		}
		add(exposed[n.ID] || model.Bool(n.Properties, model.PropExposed), TagExposed)
		add(model.Bool(n.Properties, model.PropIsRoot), TagRoot)
		add(model.Bool(n.Properties, model.PropPrivileged), TagPrivileged)
		add(mounted[n.ID], TagSensitiveMount)
		add(secrets[n.ID], TagSecrets)
		add(len(critical[n.ID]) > 0, fmt.Sprintf(tagCriticalCVEs, len(critical[n.ID])))
		add(model.String(n.Properties, model.PropCVEScan) != model.CVEScanOK, TagCVEsUnknown)
		add(data[n.ID], TagReachesData)
		add(admin[n.ID], TagAdminAccount)
		add(escapes[n.ID], TagEscapes)
		for _, id := range ids {
			// A container that two sources saw has what either of them saw.
			have, seen := tags[id]
			if !seen {
				have = []string{}
			}
			for _, tag := range own {
				if !slices.Contains(have, tag) {
					have = append(have, tag)
				}
			}
			tags[id] = have
			if n.Type == model.NodeWorkload {
				names[id] = n.Label
			}
		}
	}
	return tags, names
}

// all names the resources that an edge with all_of stands for.
type all struct {
	source, account string
	typ             model.NodeType
}

// reach returns the nodes from which an attacker can get at stored data, and
// those from which an account or cluster can be administered. It walks the edges
// backwards from the ends, so one walk answers for every container. An edge that
// holds only under a policy condition counts.
func reach(nodes []model.Node, edges []model.Edge) (data, admin map[string]bool) {
	byID := make(map[string]model.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	allOf := func(account string, t model.NodeType) all {
		n := byID[account]
		return all{model.ResourceKind(account), model.String(n.Properties, model.PropAccount), t}
	}
	into := map[string][]string{} // node -> where it can be moved to from
	intoAll := map[all][]string{}
	move := func(from, to string) { into[to] = append(into[to], from) }

	var reads, controls []string
	identities := map[string][]string{} // machine -> what it runs as
	for _, e := range edges {
		every := model.NodeType(model.String(e.Properties, model.PropAllOf))
		switch e.Type {
		case model.EdgeRunsAs:
			move(e.From, e.To)
			identities[e.From] = append(identities[e.From], e.To)
		case model.EdgeCanAssume:
			if every != "" {
				k := allOf(e.To, every)
				intoAll[k] = append(intoAll[k], e.From)
				continue
			}
			move(e.From, e.To)
		case model.EdgeCanEscape, model.EdgeHasSecret, model.EdgeOpensSecret:
			move(e.From, e.To)
		case model.EdgeCanRead:
			if slices.Contains(dataStores, byID[e.To].Type) || slices.Contains(dataStores, every) {
				reads = append(reads, e.From)
			}
		case model.EdgeHoldsData:
			reads = append(reads, e.From)
		case model.EdgeControls:
			controls = append(controls, e.From)
		}
	}
	// A container that can ask its machine's metadata service holds the
	// machine's identity without getting out.
	for _, e := range edges {
		if e.Type == model.EdgeRunsOn && model.Bool(byID[e.To].Properties, model.PropMetadataReachable) {
			for _, identity := range identities[e.To] {
				move(e.From, identity)
			}
		}
	}

	back := func(ends []string) map[string]bool {
		seen := map[string]bool{}
		var queue []string
		visit := func(ids []string) {
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					queue = append(queue, id)
				}
			}
		}
		visit(ends)
		expanded := map[all]bool{}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			visit(into[id])
			n := byID[id]
			if account := model.String(n.Properties, model.PropAccount); account != "" {
				k := all{model.ResourceKind(id), account, n.Type}
				if !expanded[k] {
					expanded[k] = true
					visit(intoAll[k])
				}
			}
		}
		return seen
	}
	return back(reads), back(controls)
}
