package gcp

// Service accounts, their keys, and what the access evaluation puts in the
// graph.

import (
	"context"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	iamHost       = "iam.googleapis.com"
	nativeAccount = "iam.googleapis.com/ServiceAccount"
)

type serviceAccount struct {
	Email    string `json:"email"`
	Disabled bool   `json:"disabled"`

	keys     []accountKey
	keysRead bool
	policy   *policy
}

type accountKey struct {
	Name     string `json:"name"`
	After    string `json:"validAfterTime"`
	Before   string `json:"validBeforeTime"`
	Disabled bool   `json:"disabled"`
}

type iamInventory struct {
	accounts []serviceAccount
}

func (s *scan) readIAM(ctx context.Context) {
	base := "/v1/projects/" + escaped(s.id) + "/serviceAccounts"
	found, err := list[serviceAccount](ctx, s.c, "serviceAccounts.list", iamHost, base, url.Values{"pageSize": {"100"}}, "accounts")
	s.miss("iam.serviceAccounts.list", "projects", s.id, err)
	s.inv.iam.accounts = found
	detail(ctx, s, "service accounts", ptrs(found), func(ctx context.Context, a *serviceAccount) {
		if !emailAddress.MatchString(a.Email) {
			return
		}
		path := base + "/" + url.PathEscape(a.Email)
		var keys struct {
			Keys []accountKey `json:"keys"`
		}
		err := s.c.getJSON(ctx, "serviceAccounts.keys.list", iamHost, path+"/keys", url.Values{"keyTypes": {"USER_MANAGED"}}, &keys)
		s.miss("iam.serviceAccountKeys.list", "service accounts", a.Email, err)
		a.keys, a.keysRead = keys.Keys, err == nil
		var p policy
		err = s.c.postJSON(ctx, "serviceAccounts.getIamPolicy", iamHost, path+":getIamPolicy",
			url.Values{"options.requestedPolicyVersion": {"3"}}, struct{}{}, &p)
		s.miss("iam.serviceAccounts.getIamPolicy", "service accounts", a.Email, err)
		if err == nil {
			a.policy = &p
		}
	})
}

func (s *scan) addIAM() {
	for i := range s.inv.iam.accounts {
		a := &s.inv.iam.accounts[i]
		email := strings.ToLower(a.Email)
		if !emailAddress.MatchString(email) {
			continue
		}
		props := map[string]any{
			model.PropIdentityKind: model.IdentityServiceAccount, model.PropGCPPrincipalType: typeAccount,
			model.PropSignInName: email, model.PropActive: !a.Disabled, model.PropExternal: false, model.PropConsoleAccess: false,
			model.PropGCPDefaultSA: defaultComputeAccount.MatchString(email),
		}
		if a.keysRead {
			props[model.PropGCPUserKeys] = len(a.keys)
		}
		id := s.add(model.NodeIdentity, "//iam.googleapis.com/projects/-/serviceAccounts/"+email, email, nativeAccount, "", props)
		s.targets = append(s.targets, target{node: id, kind: tServiceAccount, email: email, policy: a.policy})
		for _, k := range a.keys {
			props := map[string]any{
				model.PropProvider: model.SourceGCP, model.PropAccount: s.id, model.PropNativeType: "iam.googleapis.com/ServiceAccountKey",
				model.PropKeyID: model.Short(last(k.Name), 128), model.PropActive: !k.Disabled && !a.Disabled,
			}
			created(props, k.After)
			expires := map[string]any{}
			created(expires, k.Before)
			if v, ok := expires[model.PropCreatedAt]; ok {
				props[model.PropExpiresAt] = v
			}
			key := model.ResourceID(model.NodeAccessKey, model.SourceGCP, "//iam.googleapis.com/"+model.Short(k.Name, 512))
			s.b.Add(model.Node{ID: key, Type: model.NodeAccessKey, Label: email + " key " + model.Short(last(k.Name), 16), Properties: props})
			s.b.Link(id, model.EdgeHasKey, key, nil)
		}
	}
}

var roleName = regexp.MustCompile(`^(roles|projects/[a-z0-9.:-]{1,100}/roles|organizations/\d{1,24}/roles)/[A-Za-z0-9_.]{1,128}$`)

// readRoles asks what each role that a policy names allows.
func (s *scan) readRoles(ctx context.Context, names []string) map[string][]string {
	type role struct {
		name        string
		permissions []string
		read        bool
	}
	var roles []role
	for _, n := range names {
		roles = append(roles, role{name: n})
	}
	detail(ctx, s, "roles", ptrs(roles), func(ctx context.Context, r *role) {
		if !roleName.MatchString(r.name) {
			s.gaps.Say("a policy names a role of an unknown form, %q", model.Short(r.name, 100))
			return
		}
		op := "roles.get"
		switch {
		case strings.HasPrefix(r.name, "projects/"):
			op = "projects.roles.get"
		case strings.HasPrefix(r.name, "organizations/"):
			op = "organizations.roles.get"
		}
		var found struct {
			Permissions []string `json:"includedPermissions"`
			Deleted     bool     `json:"deleted"`
		}
		err := s.c.getJSON(ctx, op, iamHost, "/v1/"+escaped(r.name), nil, &found)
		if err != nil {
			// Without the role's permissions its bindings are not judged, so
			// this is a gap whatever the reason.
			s.gaps.Add("iam.roles.get", "roles", r.name, err)
			return
		}
		r.read = true
		if !found.Deleted {
			r.permissions = found.Permissions
		}
	})
	out := map[string][]string{}
	for _, r := range roles {
		if r.read {
			out[r.name] = r.permissions
		}
	}
	return out
}

// addAccess works out who can do what and draws it.
func (s *scan) addAccess(ctx context.Context) {
	p := &s.inv.policies
	e := &evaluation{project: s.id, number: s.project.number(), above: p.bindings, targets: s.targets}
	for _, t := range s.targets {
		if t.kind == tServiceAccount {
			if who, ok := parseMember("serviceAccount:"+t.email, e.project, e.number); ok {
				e.known = append(e.known, who)
			}
		}
	}
	e.roles = s.readRoles(ctx, e.rolesUsed())
	r := e.evaluate()
	if len(r.odd) > 0 {
		slices.Sort(r.odd)
		s.gaps.Say("%d members of a form that is not understood were not judged (%s)", len(r.odd), strings.Join(r.odd[:min(len(r.odd), 5)], ", "))
	}

	complete := p.project && p.complete
	for _, name := range slices.Sorted(maps.Keys(r.actors)) {
		if a := r.actors[name]; a.kind != typeAgent {
			s.addActor(a, p.project, complete)
		}
	}
	for _, g := range r.grants {
		a := r.actors[g.from]
		if a.kind == typeAgent {
			continue
		}
		s.link(a.node, g, g.cond)
	}
	s.addTrust(r)
	s.addPublic(r)
	s.addLimited(r, e, complete)
}

// link draws one grant from a node.
func (s *scan) link(from string, g grant, cond string) {
	via := g.via
	if len(via) > 6 {
		via = via[:6]
	}
	props := map[string]any{model.PropVia: strings.Join(via, ", ")}
	conditionalOn(props, cond)
	to := g.to
	if to == "" {
		to = s.account
		if g.allOf != "" {
			props[model.PropAllOf] = string(g.allOf)
		}
	}
	s.b.Link(from, g.typ, to, props)
}

// addActor gives a principal its node, or a listed service account what it
// amounts to. "No" is only said when every policy and role was read.
func (s *scan) addActor(a *actor, read, complete bool) {
	old, known := s.b.Node(a.node)
	if !known || model.Bool(old.Properties, model.PropStub) {
		props := map[string]any{
			model.PropProvider: model.SourceGCP, model.PropIdentityKind: a.identity, model.PropGCPPrincipalType: a.kind,
		}
		// An account of another project is that project's to describe.
		foreign := a.kind == typeAccount
		if foreign {
			props[model.PropStub] = true
			props[model.PropSignInName] = a.email
		} else {
			props[model.PropAccount] = s.id
		}
		if external, known := s.outside(a); known {
			props[model.PropExternal] = external
		}
		// Only a person has a password to sign in with.
		switch a.kind {
		case typeUser:
			props[model.PropConsoleAccess] = true
		case typeAccount, typeFederated, typeEveryone:
			props[model.PropConsoleAccess] = false
		}
		if a.subject != "" {
			props[model.PropFederatedSubjects] = []string{a.subject}
		}
		s.b.Add(model.Node{ID: a.node, Type: model.NodeIdentity, Label: a.label, Properties: props})
	}
	if !read {
		return
	}
	switch {
	case a.admin:
		s.b.Set(a.node, model.PropAdmin, true)
	case complete && !a.unsure && !a.sometimes:
		s.b.Set(a.node, model.PropAdmin, false)
	}
	sure := complete && !a.unsure && !a.might
	switch {
	// An administrator has nothing more to gain.
	case a.admin:
		s.b.Set(a.node, model.PropEscalates, false)
		s.b.Set(a.node, model.PropEscalation, []string{})
	case a.escalates:
		s.b.Set(a.node, model.PropEscalates, true)
		if len(a.escalation) > 0 {
			s.b.Set(a.node, model.PropEscalation, a.escalation[:min(len(a.escalation), 20)])
		}
	case sure:
		s.b.Set(a.node, model.PropEscalates, false)
		s.b.Set(a.node, model.PropEscalation, []string{})
	}
}

// outside reports whether a principal belongs to someone else. For a person at
// a domain that is not the organisation's it is not known: a company may have
// several.
func (s *scan) outside(a *actor) (external, known bool) {
	own := s.inv.policies.domain
	switch a.kind {
	case typeAccount:
		home, ok := homeOf(a.email, s.project.number())
		return home != s.id && home != "this", ok
	case typeUser, typeGroup, typeDomain:
		domain := a.node[strings.LastIndexByte(a.node, ':')+1:]
		domain = domain[strings.LastIndexByte(domain, '@')+1:]
		if own != "" && domain == own {
			return false, true
		}
		// In a project without an organisation a personal account may well
		// be its owner's.
		return true, a.external && s.project.Parent != ""
	case typeFederated:
		if a.subject != "" {
			pool, _, _ := strings.Cut(a.subject, " ")
			return pool != s.id+".svc.id.goog", true
		}
		return true, true
	}
	return true, a.kind == typeEveryone
}

// homeOf gives the project a service account belongs to, as its address says.
// number is the scanned project's, for the accounts that are named by one.
func homeOf(email, number string) (project string, known bool) {
	name, domain, _ := strings.Cut(email, "@")
	if p, ok := strings.CutSuffix(domain, ".iam.gserviceaccount.com"); ok {
		return p, true
	}
	switch domain {
	case "appspot.gserviceaccount.com":
		return name, true
	case "developer.gserviceaccount.com":
		owner, ok := strings.CutSuffix(name, "-compute")
		if !ok || number == "" {
			return "", false
		}
		if owner == number {
			return "this", true
		}
		return "another", true
	}
	return "", false
}

// addTrust records which outside identities may become each service account.
func (s *scan) addTrust(r *result) {
	for _, t := range s.targets {
		if t.kind != tServiceAccount || t.policy == nil {
			continue
		}
		var subjects []string
		external := []string{}
		wide := false
		for _, who := range r.trust[t.node] {
			if who.subject != "" {
				subjects = append(subjects, who.subject)
				continue
			}
			external = append(external, model.Short(who.member, 300))
			wide = wide || who.poolWide
		}
		slices.Sort(subjects)
		slices.Sort(external)
		if subjects != nil {
			s.b.Set(t.node, model.PropFederatedSubjects, slices.Compact(subjects))
		}
		s.b.Set(t.node, model.PropGCPExternalTrust, slices.Compact(external))
		s.b.Set(t.node, model.PropGCPPoolWideTrust, wide)
		anyone := slices.ContainsFunc(r.grants, func(g grant) bool {
			a := r.actors[g.from]
			return g.typ == model.EdgeCanAssume && g.to == t.node && a.kind == typeEveryone
		})
		if anyone || !r.blind[t.node] {
			s.b.Set(t.node, model.PropAssumableByAnyone, anyone)
		}
	}
}

// addPublic marks what anyone can use. That nobody can is not said where
// everyone has a role that was not read.
func (s *scan) addPublic(r *result) {
	for _, t := range s.targets {
		if t.policy == nil || t.kind == tServiceAccount || t.kind == tBucket {
			continue
		}
		o := r.public[t.node]
		if o.open() || !r.blind[t.node] {
			s.b.Set(t.node, model.PropPublic, o.open())
		}
		if t.kind == tDataset && (o.read || o.write) {
			cond := o.readIf
			if !o.read {
				cond = o.writeIf
			}
			s.expose(t.node, []string{"tcp/443"}, "its access list lets anyone in", cond)
		}
	}
	s.openBuckets(r)
}

// addLimited gives machines with narrow access scopes an identity with only
// what their token can do.
func (s *scan) addLimited(r *result, e *evaluation, complete bool) {
	for _, l := range s.facts.limited {
		s.b.Add(model.Node{ID: l.node, Type: model.NodeIdentity, Label: model.Short(l.label, maxName), Properties: map[string]any{
			model.PropProvider: model.SourceGCP, model.PropAccount: s.id, model.PropIdentityKind: model.IdentityServiceAccount,
			model.PropGCPPrincipalType: typeLimited, model.PropGCPServiceAccount: l.email, model.PropGCPScopes: l.scopes,
			model.PropConsoleAccess: false,
			// No scope short of all of them sets who may do what in the project.
			model.PropAdmin: false,
		}})
		for _, machine := range l.machines {
			s.b.Link(machine, model.EdgeRunsAs, l.node, nil)
		}
		who, ok := parseMember("serviceAccount:"+l.email, e.project, e.number)
		if !ok {
			continue
		}
		a := r.actors[who.member]
		if a == nil {
			// The policies may write the address in other letters.
			for _, other := range r.actors {
				if other.node == who.node {
					a = other
				}
			}
		}
		if a == nil {
			continue
		}
		if external, known := s.outside(a); known {
			s.b.Set(l.node, model.PropExternal, external)
		}
		s.judgeLimited(r, l, a, complete)
		if escapes(a, l.scopes) {
			for _, machine := range l.machines {
				edge := map[string]any{}
				conditionalOn(edge, "the access scopes are narrow, but let the machine get a token for the account without them")
				s.b.Link(machine, model.EdgeRunsAs, a.node, edge)
			}
		}
	}
}

// scopedGrants returns the grants of an account that a token with the scopes can use.
func scopedGrants(grants []grant, scopes []string) []grant {
	var out []grant
	for _, g := range grants {
		g.via = slices.DeleteFunc(slices.Clone(g.via), func(p string) bool { return !scopeAllows(scopes, p) })
		if len(g.via) > 0 {
			out = append(out, g)
		}
	}
	return out
}

func (s *scan) judgeLimited(r *result, l limitedAccount, a *actor, complete bool) {
	// The stores one by one: the scopes may cover only some of a type.
	grants := collapse(scopedGrants(r.reach[a.member], l.scopes), r.stores)
	var other []grant
	for _, g := range r.grants {
		if g.from == a.member && g.store == "" && g.allOf == "" {
			other = append(other, g)
		}
	}
	other = scopedGrants(other, l.scopes)
	var escalation []string
	for _, p := range a.escalation {
		if scopeAllows(l.scopes, p) {
			escalation = append(escalation, p)
		}
	}
	// The scopes may hide what the account can do and still let the machine
	// get a token without them.
	unsettled := a.escalates && escapes(a, l.scopes)
	for _, g := range slices.Concat(grants, other) {
		s.link(l.node, g, g.cond)
		if g.typ != model.EdgeCanAssume {
			continue
		}
		switch {
		case r.strong[g.to] && g.cond == "":
			escalation = append(escalation, "can become a service account that can")
		case r.strong[g.to] || r.maybe[g.to]:
			unsettled = true
		}
	}
	escalation = slices.Compact(escalation)
	switch {
	case len(escalation) > 0:
		s.b.Set(l.node, model.PropEscalates, true)
		s.b.Set(l.node, model.PropEscalation, escalation[:min(len(escalation), 20)])
	case complete && !a.unsure && !a.might && !unsettled:
		s.b.Set(l.node, model.PropEscalates, false)
		s.b.Set(l.node, model.PropEscalation, []string{})
	}
}

// escapes reports whether a token with the scopes can get one without them:
// by starting a machine that runs as the account, or by making a key.
func escapes(a *actor, scopes []string) bool {
	has := func(p string) bool {
		_, ok := a.all[p]
		return ok && scopeAllows(scopes, p)
	}
	_, actAs := a.all["iam.serviceAccounts.actAs"]
	return has("compute.instances.create") && actAs ||
		has("iam.serviceAccountKeys.create") || has("iam.serviceAccounts.getAccessToken")
}
