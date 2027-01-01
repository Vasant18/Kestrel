package activity

import (
	"github.com/Vasant18/Kestrel/internal/model"
)

// Blast radius tags: what the actor of an event can do, as far as the newest
// scans know.
const (
	TagAdmin           = "ADMIN"             // the identity has full control
	TagCanAdminAccount = "CAN_ADMIN_ACCOUNT" // it, or one it can become, can administer an account or cluster
	TagCanReachData    = "CAN_REACH_DATA"    // it, or one it can become, can read or change a store with sensitive data
	TagExternal        = "EXTERNAL"          // belongs to another account or company
	TagRoot            = "ROOT"              // the root user
	TagNoMFA           = "NO_MFA"            // no second factor on the call or on the identity
	TagNotScanned      = "NOT_IN_LAST_SCAN"  // the scans do not know this actor
)

const (
	maxAssumed = 5     // identities reached one after another
	maxVisited = 1_000 // identities looked at for one actor
)

// index is the part of the graph that says what an identity can do. A nil index
// knows nothing.
type index struct {
	identities map[string]model.Node
	names      map[string]string // provider and sign-in name to id; "" when two have it
	assume     map[string][]string
	reach      map[string][]model.Edge // CAN_READ and CAN_WRITE
	controls   map[string]bool
	account    map[string]string // account node to its account
	data       map[string]bool   // stores that hold sensitive data
	dataOfType map[string]bool   // account and node type with such a store
}

func newIndex(nodes []model.Node, edges []model.Edge) *index {
	x := &index{
		identities: map[string]model.Node{}, names: map[string]string{},
		assume: map[string][]string{}, reach: map[string][]model.Edge{},
		controls: map[string]bool{}, account: map[string]string{},
		data: map[string]bool{}, dataOfType: map[string]bool{},
	}
	byID := map[string]model.Node{}
	for _, n := range nodes {
		byID[n.ID] = n
		switch n.Type {
		case model.NodeAccount:
			x.account[n.ID] = model.String(n.Properties, model.PropAccount)
		case model.NodeIdentity:
			x.identities[n.ID] = n
			name := model.String(n.Properties, model.PropSignInName)
			if name == "" {
				continue
			}
			key := model.ResourceKind(n.ID) + "\x00" + name
			if other, ok := x.names[key]; ok && other != n.ID {
				x.names[key] = ""
			} else {
				x.names[key] = n.ID
			}
		}
	}
	for _, e := range edges {
		switch e.Type {
		case model.EdgeCanAssume:
			x.assume[e.From] = append(x.assume[e.From], e.To)
		case model.EdgeCanRead, model.EdgeCanWrite:
			x.reach[e.From] = append(x.reach[e.From], e)
		case model.EdgeControls:
			x.controls[e.From] = true
		case model.EdgeHoldsData:
			x.data[e.From] = true
			if n, ok := byID[e.From]; ok {
				x.dataOfType[model.String(n.Properties, model.PropAccount)+"\x00"+string(n.Type)] = true
			}
		}
	}
	return x
}

// find returns the identity an event names, by node id or by sign-in name.
func (x *index) find(ev *model.ActivityEvent) (model.Node, bool) {
	if x == nil || ev.Actor == "" {
		return model.Node{}, false
	}
	if n, ok := x.identities[ev.Actor]; ok && model.ResourceKind(n.ID) == ev.Provider {
		return n, true
	}
	n, ok := x.identities[x.names[ev.Provider+"\x00"+ev.Actor]]
	return n, ok
}

// canReach reports whether an identity can read or change sensitive data.
func (x *index) canReach(id string) bool {
	for _, e := range x.reach[id] {
		// One edge to an account stands for every store of a type in it.
		if t := model.String(e.Properties, model.PropAllOf); t != "" {
			if account := x.account[e.To]; account != "" && x.dataOfType[account+"\x00"+t] {
				return true
			}
			continue
		}
		if x.data[e.To] {
			return true
		}
	}
	return false
}

// radius gives the tags of an event's actor. What the event itself says counts
// even when the scans do not know the actor.
func (x *index) radius(ev *model.ActivityEvent) []string {
	tags := []string{}
	add := func(on bool, tag string) {
		if on {
			tags = append(tags, tag)
		}
	}
	root := ev.Root != nil && *ev.Root
	noMFA := ev.MFA != nil && !*ev.MFA
	n, found := x.find(ev)
	if !found {
		add(root, TagRoot)
		add(noMFA, TagNoMFA)
		// An anonymous caller is nobody a scan could have listed.
		add(ev.Anonymous == nil || !*ev.Anonymous, TagNotScanned)
		return tags
	}

	p := n.Properties
	admin, data := false, false
	seen := map[string]bool{n.ID: true}
	next := []string{n.ID}
	for hop := 0; hop <= maxAssumed && len(next) > 0; hop++ {
		var after []string
		for _, id := range next {
			admin = admin || x.controls[id] || model.Bool(x.identities[id].Properties, model.PropAdmin)
			data = data || x.canReach(id)
			for _, to := range x.assume[id] {
				if !seen[to] && len(seen) < maxVisited {
					seen[to] = true
					after = append(after, to)
				}
			}
		}
		next = after
	}
	mfa, known := p[model.PropMFA].(bool)
	add(model.Bool(p, model.PropAdmin), TagAdmin)
	add(admin, TagCanAdminAccount)
	add(data, TagCanReachData)
	add(model.Bool(p, model.PropExternal), TagExternal)
	add(root || model.String(p, model.PropIdentityKind) == model.IdentityRoot, TagRoot)
	add(noMFA || known && !mfa, TagNoMFA)
	return tags
}
