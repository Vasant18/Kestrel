package gcp

// This file decides who can do what. It reads nothing: policies and the
// permissions of roles go in, grants come out.

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// policy is an IAM allow policy.
type policy struct {
	Bindings     []binding     `json:"bindings"`
	AuditConfigs []auditConfig `json:"auditConfigs"`
}

type binding struct {
	Role      string     `json:"role"`
	Members   []string   `json:"members"`
	Condition *condition `json:"condition"`
}

type condition struct {
	Title      string `json:"title"`
	Expression string `json:"expression"`
}

type auditConfig struct {
	Service string `json:"service"`
	Logs    []struct {
		Type   string   `json:"logType"`
		Exempt []string `json:"exemptedMembers"`
	} `json:"auditLogConfigs"`
}

// Kinds of thing a policy can be on.
const (
	tServiceAccount = "serviceAccount"
	tBucket         = "bucket"
	tSecret         = "secret"
	tDataset        = "dataset"
	tSQL            = "sql"
	tSpanner        = "spanner"
	tFirestore      = "firestore"
	tTopic          = "topic"
	tSubscription   = "subscription"
	tRepository     = "repository"
	tKey            = "key"
)

// rights names the permissions that matter for one kind of thing.
type rights struct {
	node        model.NodeType
	read, write []string
	grant       []string // can give itself both
	// open are rights that read and change nothing, and still leave the thing
	// open to anyone when everyone holds them.
	open []openRight
}

type openRight struct{ permission, allows string }

var rightsOf = map[string]rights{
	tBucket: {node: model.NodeBucket, read: []string{"storage.objects.get"},
		write: []string{"storage.objects.create", "storage.objects.delete", "storage.objects.update"},
		grant: []string{"storage.buckets.setIamPolicy"},
		open:  []openRight{{"storage.objects.list", allowsList}}},
	tSecret: {node: model.NodeSecretStore, read: []string{"secretmanager.versions.access"},
		write: []string{"secretmanager.versions.add"}, grant: []string{"secretmanager.secrets.setIamPolicy"}},
	tDataset: {node: model.NodeDatabase, read: []string{"bigquery.tables.getData"},
		write: []string{"bigquery.tables.updateData"}, grant: []string{"bigquery.datasets.setIamPolicy"}},
	// Cloud SQL has its own users. These are the rights that get data out of it
	// without one.
	tSQL: {node: model.NodeDatabase, read: []string{"cloudsql.instances.export", "cloudsql.users.create", "cloudsql.users.update"},
		write: []string{"cloudsql.instances.import", "cloudsql.users.create", "cloudsql.users.update"}},
	tSpanner: {node: model.NodeDatabase, read: []string{"spanner.databases.select"},
		write: []string{"spanner.databases.write"}, grant: []string{"spanner.databases.setIamPolicy"}},
	tFirestore: {node: model.NodeDatabase, read: []string{"datastore.entities.get"},
		write: []string{"datastore.entities.create", "datastore.entities.update", "datastore.entities.delete"}},
	tTopic: {node: model.NodeQueue, write: []string{"pubsub.topics.publish"}, grant: []string{"pubsub.topics.setIamPolicy"},
		open: []openRight{{"pubsub.topics.attachSubscription", "subscribe to it"}}},
	tSubscription: {node: model.NodeQueue, read: []string{"pubsub.subscriptions.consume"},
		grant: []string{"pubsub.subscriptions.setIamPolicy"}},
	tKey: {node: model.NodeKey, read: []string{"cloudkms.cryptoKeyVersions.useToDecrypt"},
		write: []string{"cloudkms.cryptoKeyVersions.useToEncrypt"}, grant: []string{"cloudkms.cryptoKeys.setIamPolicy"},
		open: []openRight{{"cloudkms.cryptoKeyVersions.useToSign", "sign with it"},
			{"cloudkms.cryptoKeyVersions.useToDecapsulate", "decapsulate with it"}}},
	tRepository: {node: model.NodeRegistry, read: []string{"artifactregistry.repositories.downloadArtifacts"},
		write: []string{"artifactregistry.repositories.uploadArtifacts"},
		grant: []string{"artifactregistry.repositories.setIamPolicy"}},
}

const allowsList = "list the names of its objects"

// Permissions that make their holder another service account.
var assumePermissions = []string{
	"iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signJwt",
	"iam.serviceAccounts.signBlob", "iam.serviceAccountKeys.create", "iam.serviceAccounts.setIamPolicy",
}

// Permissions on a project, a folder or an organisation that let their holder
// get more than it has. The right to change the policy of one kind of store is
// not among them: it gives no control of the project, and shows as CAN_READ
// and CAN_WRITE of the stores.
var escalationPermissions = slices.Concat(assumePermissions, []string{
	"resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
	"resourcemanager.organizations.setIamPolicy", "iam.roles.update", "iam.serviceAccounts.implicitDelegation",
	"deploymentmanager.deployments.create", "cloudbuild.builds.create", "orgpolicy.policy.set",
	"compute.instances.setMetadata", "compute.projects.setCommonInstanceMetadata",
	"cloudfunctions.functions.sourceCodeSet", "storage.hmacKeys.create", "serviceusage.apiKeys.create",
})

const (
	roleOwner  = "roles/owner"
	roleEditor = "roles/editor"
	roleViewer = "roles/viewer"
	// Manage all stores of an account: beyond this many, one edge stands for them.
	maxStoreEdges = 200
)

// target is a resource with the policy of its own.
type target struct {
	node   string // node id
	kind   string
	email  string  // of a service account
	policy *policy // nil: none, or not read
}

// held is the permissions someone has, each with the condition it depends on,
// "" for none.
type held map[string]string

// add keeps the least limited way to a permission.
func (h held) add(permission, cond string) {
	if old, ok := h[permission]; !ok || old != "" && cond == "" {
		h[permission] = cond
	}
}

// pick returns the wanted permissions that are held, and the condition they
// depend on when none of them is free of one.
func (h held) pick(wanted []string) (have []string, cond string) {
	free := false
	for _, p := range wanted {
		if c, ok := h[p]; ok {
			have = append(have, p)
			free = free || c == ""
			cond = cmp.Or(cond, c)
		}
	}
	if free {
		cond = ""
	}
	return have, cond
}

// actor is a principal of the policies.
type actor struct {
	principal
	all        held            // from the project and above
	roles      map[string]bool // unconditional roles from the project and above
	admin      bool
	control    string // why it administers the project, "" when it does not
	controlIf  string // the condition of that, "" for none
	escalation []string
	escalates  bool
	sometimes  bool // some of its rights depend on a condition
	might      bool // it may escalate, which could not be settled
	unsure     bool // a role of its could not be read
}

// grant is an edge from an actor.
type grant struct {
	from  string // member
	to    string // node id; "" for the account
	typ   model.EdgeType
	allOf model.NodeType
	store model.NodeType // of the store the grant is for
	via   []string
	cond  string
}

type openness struct {
	read, write bool
	readIf      string // condition of the read, "" for none
	writeIf     string
	other       map[string]string // what else anyone may do, to its condition
}

type result struct {
	actors map[string]*actor
	grants []grant
	stores map[model.NodeType]int // how many nodes of each type there are
	reach  map[string][]grant     // by member, a grant for each store it reaches
	public map[string]openness    // by node id
	blind  map[string]bool        // node ids where everyone has a role that was not read
	trust  map[string][]principal // federated principals that may become a service account, by node id
	strong map[string]bool        // node ids of service accounts that escalate
	maybe  map[string]bool        // and of those that may
	odd    []string               // members of a form that is not understood
}

type evaluation struct {
	project string // id
	number  string
	above   []binding // of the project, its folders and the organisation
	targets []target
	roles   map[string][]string // permissions of each role that was read
	known   []principal         // judged even when no policy names them
}

// rolesUsed lists every role the policies name.
func (e *evaluation) rolesUsed() []string {
	used := map[string]bool{}
	for _, b := range e.above {
		used[b.Role] = true
	}
	for _, t := range e.targets {
		if t.policy != nil {
			for _, b := range t.policy.Bindings {
				used[b.Role] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(used))
}

func (e *evaluation) conditionOf(b binding) string {
	if b.Condition == nil {
		return ""
	}
	return cmp.Or(model.Short(b.Condition.Title, 100), model.Short(b.Condition.Expression, 200), "a condition")
}

func (r *result) actor(p principal) *actor {
	a, ok := r.actors[p.member]
	if !ok {
		a = &actor{principal: p, all: held{}, roles: map[string]bool{}}
		r.actors[p.member] = a
	}
	return a
}

// members turns the members of a binding into principals. The convenience names
// of buckets and datasets stand for who has the basic role on the project.
func (e *evaluation) members(r *result, members []string) []principal {
	var out []principal
	for _, m := range members {
		if role, project, ok := convenience(m); ok {
			if project != e.project && project != e.number && project != "" {
				continue
			}
			for _, b := range e.above {
				if b.Role == role && b.Condition == nil {
					for _, inner := range b.Members {
						if p, ok := parseMember(inner, e.project, e.number); ok {
							out = append(out, p)
						}
					}
				}
			}
			continue
		}
		if strings.HasPrefix(m, "deleted:") {
			continue
		}
		p, ok := parseMember(m, e.project, e.number)
		if !ok {
			if !slices.Contains(r.odd, m) {
				r.odd = append(r.odd, model.Short(m, 200))
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

// apply adds what bindings give to each of their members.
func (e *evaluation) apply(r *result, bindings []binding, into func(*actor) held, project bool) {
	for _, b := range bindings {
		permissions, read := e.roles[b.Role]
		cond := e.conditionOf(b)
		for _, p := range e.members(r, b.Members) {
			a := r.actor(p)
			if !read {
				a.unsure = true
			}
			h := into(a)
			for _, permission := range permissions {
				h.add(permission, cond)
			}
			if project {
				if cond == "" {
					a.roles[b.Role] = true
				} else {
					a.sometimes = true
				}
				// Owner and Editor administer the project whether or not their
				// permissions could be read.
				if b.Role == roleOwner || b.Role == roleEditor {
					if a.control == "" || a.controlIf != "" && cond == "" {
						a.control, a.controlIf = b.Role, cond
					}
				}
			}
		}
	}
}

// evaluate turns the policies into grants.
func (e *evaluation) evaluate() *result {
	r := &result{actors: map[string]*actor{}, public: map[string]openness{}, trust: map[string][]principal{},
		blind: map[string]bool{}, reach: map[string][]grant{}, stores: map[model.NodeType]int{}}
	for _, p := range e.known {
		r.actor(p)
	}
	e.apply(r, e.above, func(a *actor) held { return a.all }, true)

	// What each resource's own policy adds.
	own := make([]map[string]held, len(e.targets))
	// What anyone is given on the project or above reaches every resource.
	blindAbove := slices.ContainsFunc(e.above, func(b binding) bool {
		_, read := e.roles[b.Role]
		return !read && forEveryone(b.Members)
	})
	for i, t := range e.targets {
		if blindAbove {
			r.blind[t.node] = true
		}
		if t.policy == nil {
			continue
		}
		own[i] = map[string]held{}
		for _, b := range t.policy.Bindings {
			if _, read := e.roles[b.Role]; !read && forEveryone(b.Members) {
				r.blind[t.node] = true
			}
		}
		e.apply(r, t.policy.Bindings, func(a *actor) held {
			h, ok := own[i][a.member]
			if !ok {
				h = held{}
				own[i][a.member] = h
			}
			return h
		}, false)
	}

	for _, t := range e.targets {
		if want, ok := rightsOf[t.kind]; ok {
			r.stores[want.node]++
		}
	}

	names := slices.Sorted(maps.Keys(r.actors))
	for _, name := range names {
		a := r.actors[name]
		e.judgeProject(a)
		if a.control != "" {
			r.grants = append(r.grants, grant{from: name, typ: model.EdgeControls, via: []string{a.control}, cond: a.controlIf})
		}
	}
	for _, name := range names {
		a := r.actors[name]
		if a.identity == model.IdentityService {
			continue // nobody can hold a service agent of Google
		}
		everyone := a.identity == model.IdentityEveryone || a.identity == model.IdentityAnySignedIn
		var reach []grant
		for i, t := range e.targets {
			h := a.all
			if extra := own[i][name]; extra != nil {
				h = maps.Clone(a.all)
				for p, c := range extra {
					h.add(p, c)
				}
			}
			if len(h) == 0 {
				continue
			}
			if t.kind == tServiceAccount {
				e.judgeAssume(r, a, t, h)
				continue
			}
			want, ok := rightsOf[t.kind]
			if !ok {
				continue
			}
			if everyone {
				for _, o := range want.open {
					if cond, has := h[o.permission]; has {
						r.openOther(t.node, o.allows, cond)
					}
				}
			}
			for _, way := range []struct {
				typ   model.EdgeType
				perms []string
			}{{model.EdgeCanRead, want.read}, {model.EdgeCanWrite, want.write}} {
				if way.perms == nil {
					continue
				}
				have, cond := h.pick(way.perms)
				// Who may change the policy can give itself the right, whether
				// that is granted on the resource or on the project.
				if more, c := h.pick(want.grant); len(more) > 0 {
					if len(have) == 0 || c == "" {
						cond = c
					}
					have = append(have, more...)
				}
				if len(have) == 0 {
					continue
				}
				reach = append(reach, grant{from: name, to: t.node, typ: way.typ, store: want.node, via: have, cond: cond})
				if everyone {
					r.open(t.node, way.typ, cond)
				}
			}
		}
		r.reach[name] = reach
		r.grants = append(r.grants, collapse(reach, r.stores)...)
	}
	e.spread(r)
	return r
}

func (r *result) open(node string, typ model.EdgeType, cond string) {
	o := r.public[node]
	if typ == model.EdgeCanRead {
		if !o.read || cond == "" {
			o.readIf = cond
		}
		o.read = true
	} else {
		if !o.write || cond == "" {
			o.writeIf = cond
		}
		o.write = true
	}
	r.public[node] = o
}

func (r *result) openOther(node, allows, cond string) {
	o := r.public[node]
	if o.other == nil {
		o.other = map[string]string{}
	}
	if old, ok := o.other[allows]; !ok || old != "" && cond == "" {
		o.other[allows] = cond
	}
	r.public[node] = o
}

// open reports whether anyone can do anything with the thing.
func (o openness) open() bool { return o.read || o.write || len(o.other) > 0 }

func forEveryone(members []string) bool {
	return slices.Contains(members, "allUsers") || slices.Contains(members, "allAuthenticatedUsers")
}

// judgeProject says what an actor's rights on the project and above amount to.
func (e *evaluation) judgeProject(a *actor) {
	setPolicy, cond := a.all.pick([]string{"resourcemanager.projects.setIamPolicy"})
	if len(setPolicy) > 0 {
		if a.control == "" || a.controlIf != "" && cond == "" {
			a.control, a.controlIf = setPolicy[0], cond
		}
	}
	_, mayDelete := a.all["resourcemanager.projects.delete"]
	a.admin = a.roles[roleOwner] || len(setPolicy) > 0 && cond == "" && mayDelete && a.all["resourcemanager.projects.delete"] == ""
	for _, p := range escalationPermissions {
		if c, ok := a.all[p]; ok {
			if c == "" {
				a.escalation = append(a.escalation, p)
			} else {
				a.sometimes, a.might = true, true
			}
		}
	}
	slices.Sort(a.escalation)
	a.escalation = slices.Compact(a.escalation)
	a.escalates = a.admin || len(a.escalation) > 0
}

// judgeAssume adds the ways one actor can become one service account.
func (e *evaluation) judgeAssume(r *result, a *actor, t target, h held) {
	have, cond := h.pick(assumePermissions)
	if len(have) == 0 {
		return
	}
	switch {
	case a.subject != "":
		// A workload of another system: the account lists whom it trusts.
		if cond == "" {
			r.trust[t.node] = append(r.trust[t.node], a.principal)
			return
		}
	case a.federated:
		r.trust[t.node] = append(r.trust[t.node], a.principal)
	}
	if a.email != "" && strings.EqualFold(a.email, t.email) {
		return
	}
	r.grants = append(r.grants, grant{from: a.member, to: t.node, typ: model.EdgeCanAssume, via: have, cond: cond})
}
