// Package rbac works out what Azure principals can reach. It takes role
// definitions, role assignments, deny assignments and vault access policies in,
// and gives edges and facts about principals back. It sends no request.
//
// A principal is named by its Entra object id. Which users and service
// principals belong to a group is not known here: that needs Microsoft Graph, so
// an assignment to a group counts for the group only.
package rbac

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Permissions is one permission block of a role or a deny assignment.
type Permissions struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

type Role struct {
	Name        string
	Custom      bool
	Permissions []Permissions
}

// Assignment gives a principal a role at a scope. Scopes and role ids are in
// lower case.
type Assignment struct {
	Scope     string
	Role      string // the GUID of the role definition
	Principal string // object id
	Condition string
}

// Deny takes rights away whatever roles say.
type Deny struct {
	Name          string
	Scope         string
	ThisScopeOnly bool     // not applied to the scopes below
	Principals    []string // object ids; Everyone stands for all
	Excluded      []string
	Condition     string
	Permissions   []Permissions
}

// Everyone is the principal id a deny assignment uses for all principals.
const Everyone = "00000000-0000-0000-0000-000000000000"

// AccessPolicy is an entry of a key vault that is not governed by roles.
type AccessPolicy struct {
	Principal string
	Secrets   []string // permissions on secrets: get, list, set, all, ...
}

// What a resource is decides which actions reach what it holds.
type Kind int

const (
	StorageAccount Kind = iota
	Container
	Vault
	Cosmos
	Disk
	Messaging // Service Bus and Event Hubs namespaces
	Registry
	Cluster
	Machine // virtual machines and scale sets
	ScaleSet
	Site // App Service and Functions
	ContainerApp
	ContainerGroup
	ManagedIdentity
)

type Resource struct {
	Node string
	ID   string // resource id in lower case
	Type model.NodeType
	Kind Kind

	// Keys is the resource whose keys also open this one: the storage account
	// of a container, or the resource itself.
	Keys      string
	LocalAuth *bool // whether those keys work; nil when not known, which counts as yes

	ByPolicy bool // a vault governed by access policies
	Policies []AccessPolicy

	// Holds lists the object ids of the identities the resource runs as.
	Holds []string

	// Assigned gives, for an identity in Holds that is user-assigned, the id of
	// its resource in lower case.
	Assigned map[string]string

	// Of a cluster.
	LocalAccounts *bool
	AzureRBAC     bool
	Entra         bool // people and programs sign in to it with Entra ID
	NoRunCommand  bool // the run command of the resource manager is turned off

	// Principal is the object id of a managed identity resource.
	Principal string
}

type Input struct {
	Subscription string // id in lower case
	Account      string // node id of the subscription
	Roles        map[string]Role
	Assignments  []Assignment
	Denies       []Deny
	Resources    []Resource
	// Totals is how many nodes of each type the subscription holds, also those
	// that are not among Resources.
	Totals map[model.NodeType]int
}

// Principal is what the assignments of one principal amount to.
type Principal struct {
	Admin     bool // every action on the subscription, and may hand out roles
	Escalates bool // can give itself more than it has
	How       []string
	// MaybeAdmin and MaybeEscalates say that the right hangs on a condition
	// that is not judged, so it is neither had nor not had.
	MaybeAdmin     bool
	MaybeEscalates bool
	// Complete is false when a role of the principal was not read, so that what
	// is not listed here is not known.
	Complete bool
}

type Result struct {
	Edges      []model.Edge
	Principals map[string]Principal // by object id
	// Missing lists the role definitions that assignments name and that were
	// not given.
	Missing []string
}

// NodeID names the identity with an object id.
func NodeID(objectID string) string {
	return model.ResourceID(model.NodeIdentity, model.SourceAzure, strings.ToLower(objectID))
}

// maxEach is the most stores of one type a principal gets an edge to each; past
// it, one edge to the subscription stands for all of them.
const maxEach = 200

// maxHow bounds the list of ways a principal can give itself more rights.
const maxHow = 20

// level is how sure a right is.
type level int

const (
	no level = iota
	maybe
	yes
)

type grant struct {
	level     level
	condition string
	via       string
}

func (g grant) or(o grant) grant {
	if o.level > g.level {
		return o
	}
	return g
}

func (g grant) and(o grant) grant {
	switch {
	case g.level == no || o.level == no:
		return grant{}
	case o.level < g.level:
		return grant{o.level, o.condition, cmp.Or(g.via, o.via)}
	}
	return g
}

const (
	blobRead  = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
	blobWrite = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"
	listKeys  = "Microsoft.Storage/storageAccounts/listKeys/action"
	listSAS   = "Microsoft.Storage/storageAccounts/listAccountSas/action"

	assignRoles = "Microsoft.Authorization/roleAssignments/write"
	defineRoles = "Microsoft.Authorization/roleDefinitions/write"

	assignIdentity = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"
	addCredential  = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write"
)

// placesForIdentity are actions that create something an identity can be put on.
var placesForIdentity = []string{
	"Microsoft.Compute/virtualMachines/write",
	"Microsoft.Compute/virtualMachineScaleSets/write",
	"Microsoft.Web/sites/write",
	"Microsoft.App/containerApps/write",
	"Microsoft.ContainerInstance/containerGroups/write",
	"Microsoft.Resources/deploymentScripts/write",
}

type action struct {
	name string
	data bool
}

func control(name string) action { return action{name: name} }
func data(name string) action    { return action{name: name, data: true} }

// codeRuns are the actions that let a caller run its own program on a resource,
// and so use the identities it holds.
var codeRuns = map[Kind][]action{
	Machine: {
		control("Microsoft.Compute/virtualMachines/runCommand/action"),
		control("Microsoft.Compute/virtualMachines/runCommands/write"),
		control("Microsoft.Compute/virtualMachines/extensions/write"),
		data("Microsoft.Compute/virtualMachines/loginAsAdmin/action"),
		data("Microsoft.Compute/virtualMachines/login/action"),
	},
	ScaleSet: {
		// The model of a set holds its extensions, and a new instance runs them.
		control("Microsoft.Compute/virtualMachineScaleSets/write"),
		control("Microsoft.Compute/virtualMachineScaleSets/extensions/write"),
		control("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action"),
		control("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write"),
	},
	Site: {
		// Writing an app can change the image and the command it starts with.
		control("Microsoft.Web/sites/write"),
		control("Microsoft.Web/sites/publish/action"),
		control("Microsoft.Web/sites/publishxml/action"),
		control("Microsoft.Web/sites/config/write"),
	},
	ContainerApp:   {control("Microsoft.App/containerApps/write")},
	ContainerGroup: {control("Microsoft.ContainerInstance/containerGroups/containers/exec/action")},
}

type evaluator struct {
	in     *Input
	mine   []Assignment // of the principal being judged
	id     string
	denies []Deny
}

// covers reports whether a right at scope holds for a resource id. Management
// groups and the root are above the subscription that was asked about.
func covers(scope, id string) bool {
	if scope == "/" || strings.HasPrefix(scope, "/providers/microsoft.management/managementgroups/") {
		return true
	}
	return id == scope || strings.HasPrefix(id, scope+"/")
}

// can answers whether the principal may do a on the resource or scope id.
func (e *evaluator) can(a action, id string) grant {
	var best grant
	for _, as := range e.mine {
		if best.level == yes {
			break
		}
		if !covers(as.Scope, id) {
			continue
		}
		role, ok := e.in.Roles[as.Role]
		if !ok || !allows(role.Permissions, a) {
			continue
		}
		g := grant{level: yes, via: "role " + cmp.Or(role.Name, as.Role)}
		if as.Condition != "" {
			g.level, g.condition = maybe, as.Condition
		}
		best = best.or(g)
	}
	if best.level == no {
		return best
	}
	return e.denied(a, id, best)
}

// denied takes away what a deny assignment takes away. One that may not apply
// only makes the right uncertain.
func (e *evaluator) denied(a action, id string, g grant) grant {
	for _, d := range e.denies {
		if d.ThisScopeOnly && id != d.Scope || !covers(d.Scope, id) || !allows(d.Permissions, a) {
			continue
		}
		if d.Condition == "" && len(d.Excluded) == 0 {
			return grant{}
		}
		// An excluded principal may be a group that this one belongs to.
		g.level = maybe
		g.condition = "deny assignment " + d.Name + " does not apply"
	}
	return g
}

func allows(blocks []Permissions, a action) bool {
	for _, p := range blocks {
		in, out := p.Actions, p.NotActions
		if a.data {
			in, out = p.DataActions, p.NotDataActions
		}
		if matches(in, a.name) && !matches(out, a.name) {
			return true
		}
	}
	return false
}

func matches(patterns []string, action string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		return glob(strings.ToLower(p), strings.ToLower(action))
	})
}

// glob matches * to any run of characters, slashes included.
func glob(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// Evaluate judges every principal that has a role assignment or a vault access
// policy. The result does not depend on the order of the input.
func Evaluate(in Input) Result {
	byPrincipal := map[string][]Assignment{}
	missing := map[string]bool{}
	for _, a := range in.Assignments {
		if a.Principal == "" {
			continue
		}
		byPrincipal[a.Principal] = append(byPrincipal[a.Principal], a)
		if _, ok := in.Roles[a.Role]; !ok {
			missing[a.Role] = true
		}
	}
	for _, r := range in.Resources {
		for _, p := range r.Policies {
			if _, ok := byPrincipal[p.Principal]; !ok && p.Principal != "" {
				byPrincipal[p.Principal] = nil
			}
		}
	}
	res := Result{Principals: map[string]Principal{}, Missing: slices.Sorted(maps.Keys(missing))}
	for _, id := range slices.Sorted(maps.Keys(byPrincipal)) {
		e := &evaluator{in: &in, mine: byPrincipal[id], id: id}
		for _, d := range in.Denies {
			if (slices.Contains(d.Principals, id) || slices.Contains(d.Principals, Everyone)) && !slices.Contains(d.Excluded, id) {
				e.denies = append(e.denies, d)
			}
		}
		res.principal(e)
	}
	return res
}

func (res *Result) principal(e *evaluator) {
	p := Principal{Complete: true}
	for _, a := range e.mine {
		if _, ok := e.in.Roles[a.Role]; !ok {
			p.Complete = false
		}
	}
	sub := "/subscriptions/" + e.in.Subscription
	from := NodeID(e.id)
	edges := newEdges(from)

	full := e.admin(sub)
	p.Admin, p.MaybeAdmin = full.level == yes, full.level == maybe
	edges.add(model.EdgeControls, e.in.Account, full)
	for _, a := range e.mine {
		// A right from above the subscription is judged here, where a deny of
		// the subscription applies to it.
		at := a.Scope
		if covers(at, sub) {
			at = sub
		}
		for _, right := range []struct{ name, text string }{
			{assignRoles, "can create role assignments at "},
			// Elevating access is not here: Azure grants it to Global
			// Administrators of Entra ID, whatever a role says.
			{defineRoles, "can change role definitions at "},
		} {
			g := e.can(control(right.name), at)
			switch g.level {
			case no:
				continue
			case maybe:
				p.MaybeEscalates = true
			case yes:
				p.Escalates = true
				p.How = append(p.How, right.text+a.Scope)
			}
			if right.name == assignRoles && at == sub && !p.Admin {
				g.via = "can give itself any role on the subscription"
				edges.add(model.EdgeControls, e.in.Account, g)
			}
		}
	}
	p.MaybeEscalates = p.MaybeEscalates && !p.Escalates

	var reads, writes []reach
	for i := range e.in.Resources {
		r := &e.in.Resources[i]
		read, write := e.data(r)
		if read.level > no {
			reads = append(reads, reach{r, read})
		}
		if write.level > no {
			writes = append(writes, reach{r, write})
		}
		e.become(r, edges, &p)
		if r.Kind == Cluster {
			if g := e.cluster(r); g.level > no {
				edges.add(model.EdgeControls, r.Node, g)
			}
		}
	}
	total := map[model.NodeType]int{}
	for _, r := range e.in.Resources {
		total[r.Type]++
	}
	for typ, n := range e.in.Totals {
		total[typ] = max(total[typ], n)
	}
	edges.stores(model.EdgeCanRead, reads, total, e.in.Account)
	edges.stores(model.EdgeCanWrite, writes, total, e.in.Account)

	slices.Sort(p.How)
	p.How = slices.Compact(p.How)
	if len(p.How) > maxHow {
		p.How = append(p.How[:maxHow], "and more")
	}
	res.Principals[e.id] = p
	res.Edges = append(res.Edges, edges.list()...)
}

// admin says whether the principal has full control: a role that allows every
// action, at the subscription or above, which may also hand out roles.
func (e *evaluator) admin(sub string) grant {
	var all grant
	for _, a := range e.mine {
		if !covers(a.Scope, sub) {
			continue
		}
		for _, p := range e.in.Roles[a.Role].Permissions {
			if !slices.Contains(p.Actions, "*") {
				continue
			}
			g := grant{level: yes}
			if a.Condition != "" {
				g.level, g.condition = maybe, a.Condition
			}
			all = all.or(g)
		}
	}
	if all.level == no {
		return all
	}
	g := all.and(e.can(control(assignRoles), sub))
	g.via = "full control of the subscription"
	return g
}
