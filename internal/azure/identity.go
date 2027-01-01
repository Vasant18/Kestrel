package azure

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	authorizationVersion = "2022-04-01"
	identityVersion      = "2023-01-31"
	ownerRole            = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
)

// access is what was read that role assignments are judged against.
type access struct {
	machines []*machine
	// partialMachines is set when a list of machines could not be read whole.
	partialMachines bool
	resources       []rbac.Resource
	hostnames       map[string]string // host name of an app to its node
}

// principal is a managed identity of the subscription.
type principal struct {
	name, clientID string
	system         bool
	resource       head // of a user-assigned identity
	listed         bool // the identity itself was read
	subjects       []string
	haveSubjects   bool
}

type identityBlock struct {
	PrincipalID string `json:"principalId"`
	Assigned    map[string]struct {
		PrincipalID string `json:"principalId"`
		ClientID    string `json:"clientId"`
	} `json:"userAssignedIdentities"`
}

// register notes the identities a resource has, and returns their object ids.
// The identity of the resource itself belongs to the subscription; one it was
// given may be another subscription's, and stays a stub until it is listed.
func (s *scan) register(h head) []string {
	if h.Identity == nil {
		return nil
	}
	var out []string
	if id := strings.ToLower(h.Identity.PrincipalID); guid.MatchString(id) {
		s.identities[id] = &principal{name: h.Name + " (system-assigned)", system: true, listed: true,
			resource: head{Location: h.Location}}
		out = append(out, id)
	}
	for _, key := range slices.Sorted(maps.Keys(h.Identity.Assigned)) {
		a := h.Identity.Assigned[key]
		id := strings.ToLower(a.PrincipalID)
		if !guid.MatchString(id) {
			continue
		}
		if s.identities[id] == nil {
			s.identities[id] = &principal{name: key[strings.LastIndexByte(key, '/')+1:], clientID: strings.ToLower(a.ClientID)}
		}
		out = append(out, id)
	}
	return out
}

// assigned gives, for each user-assigned identity of a resource, the id of the
// identity's own resource.
func assigned(h head) map[string]string {
	if h.Identity == nil {
		return nil
	}
	out := map[string]string{}
	for key, a := range h.Identity.Assigned {
		if id := strings.ToLower(a.PrincipalID); guid.MatchString(id) {
			out[id] = strings.ToLower(key)
		}
	}
	return out
}

// holds is register for a resource that runs code as its identities.
func (s *scan) holds(node string, h head) []string {
	ids := s.register(h)
	for _, id := range ids {
		s.b.Link(node, model.EdgeRunsAs, rbac.NodeID(id), nil)
	}
	return ids
}

type userIdentityProps struct {
	PrincipalID string `json:"principalId"`
	ClientID    string `json:"clientId"`
}

type federatedProps struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// subject writes a federated credential the way the graph matches it. One with
// a wildcard character is left out: Azure matches subjects literally, and the
// graph would read it as a pattern.
func subject(c federatedProps) (string, bool) {
	issuer := strings.TrimPrefix(c.Issuer, "https://")
	s := issuer + " " + c.Subject
	if issuer == "" || c.Subject == "" || strings.ContainsAny(s, "*?") || len(s) > 1024 {
		return "", false
	}
	return s, true
}

func (s *scan) managedIdentities(ctx context.Context) {
	all, _ := listed[userIdentityProps](ctx, s, "Microsoft.ManagedIdentity/userAssignedIdentities", identityVersion)
	const op = "Microsoft.ManagedIdentity/federatedIdentityCredentials/list"
	type answer struct {
		credentials []item[federatedProps]
		err         error
	}
	answers := each(ctx, all, func(ctx context.Context, a item[userIdentityProps]) answer {
		c, err := under[item[federatedProps]](ctx, s, op, a.ID+"/federatedIdentityCredentials", identityVersion)
		return answer{c, err}
	})
	for i, a := range all {
		id := strings.ToLower(a.Properties.PrincipalID)
		if !guid.MatchString(id) {
			continue
		}
		p := &principal{name: a.Name, clientID: strings.ToLower(a.Properties.ClientID), resource: a.head, listed: true,
			haveSubjects: s.gap(op, "managed identities", a.Name, answers[i].err)}
		for _, c := range answers[i].credentials {
			if sub, ok := subject(c.Properties); ok {
				p.subjects = append(p.subjects, sub)
			}
		}
		slices.Sort(p.subjects)
		s.identities[id] = p
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: rbac.NodeID(id), ID: strings.ToLower(a.ID), Type: model.NodeIdentity, Kind: rbac.ManagedIdentity,
			Principal: id,
		})
	}
}

type assignmentProps struct {
	Scope         string `json:"scope"`
	Role          string `json:"roleDefinitionId"`
	PrincipalID   string `json:"principalId"`
	PrincipalType string `json:"principalType"`
	Condition     string `json:"condition"`
}

type roleProps struct {
	Name        string             `json:"roleName"`
	Type        string             `json:"type"`
	Assignable  []string           `json:"assignableScopes"`
	Permissions []rbac.Permissions `json:"permissions"`
}

type denyProps struct {
	Name        string             `json:"denyAssignmentName"`
	Scope       string             `json:"scope"`
	NotChildren *bool              `json:"doNotApplyToChildScopes"`
	Condition   string             `json:"condition"`
	Permissions []rbac.Permissions `json:"permissions"`
	Principals  []struct {
		ID string `json:"id"`
	} `json:"principals"`
	Excluded []struct {
		ID string `json:"id"`
	} `json:"excludePrincipals"`
}

// lastPart is the part of an id after the last slash, in lower case.
func lastPart(id string) string {
	return strings.ToLower(id[strings.LastIndexByte(id, '/')+1:])
}

func (s *scan) denyAssignments(ctx context.Context) []rbac.Deny {
	all, _ := listed[denyProps](ctx, s, "Microsoft.Authorization/denyAssignments", authorizationVersion)
	var out []rbac.Deny
	for _, d := range all {
		p := d.Properties
		deny := rbac.Deny{Name: model.Short(cmp.Or(p.Name, d.Name), maxName), Scope: strings.ToLower(p.Scope),
			ThisScopeOnly: or(p.NotChildren, false), Condition: p.Condition, Permissions: p.Permissions}
		for _, x := range p.Principals {
			deny.Principals = append(deny.Principals, strings.ToLower(x.ID))
		}
		for _, x := range p.Excluded {
			deny.Excluded = append(deny.Excluded, strings.ToLower(x.ID))
		}
		out = append(out, deny)
	}
	return out
}

// roleDefinitions reads the roles of the subscription, then, one by one, those
// that assignments name and that are defined further down.
func (s *scan) roleDefinitions(ctx context.Context, assignments []item[assignmentProps]) (map[string]rbac.Role, []item[roleProps], bool) {
	all, whole := listed[roleProps](ctx, s, "Microsoft.Authorization/roleDefinitions", authorizationVersion)
	roles := map[string]rbac.Role{}
	keep := func(r item[roleProps]) {
		roles[lastPart(r.ID)] = rbac.Role{Name: model.Short(r.Properties.Name, maxName),
			Custom: r.Properties.Type == "CustomRole", Permissions: r.Properties.Permissions}
	}
	for _, r := range all {
		keep(r)
	}
	missing := map[string]string{} // role GUID to the id it is read at
	for _, a := range assignments {
		if id := lastPart(a.Properties.Role); guid.MatchString(id) {
			if _, ok := roles[id]; !ok {
				missing[id] = a.Properties.Role
			}
		}
	}
	const op = "Microsoft.Authorization/roleDefinitions/get"
	paths := slices.Sorted(maps.Values(missing))
	type answer struct {
		role item[roleProps]
		err  error
	}
	answers := each(ctx, paths, func(ctx context.Context, path string) answer {
		var a answer
		a.err = s.c.get(ctx, op, path, authorizationVersion, &a.role)
		return a
	})
	for i, a := range answers {
		if a.err != nil {
			s.gaps.Add(operations[op].permission, "roles", lastPart(paths[i]), a.err)
			continue
		}
		keep(a.role)
	}
	return roles, all, whole
}

// totals counts the nodes of each type the subscription holds, which one edge
// to the subscription would stand for.
func (s *scan) totals() map[model.NodeType]int {
	out := map[model.NodeType]int{}
	for _, n := range s.b.Nodes() {
		if model.String(n.Properties, model.PropAccount) == s.source.ID {
			out[n.Type]++
		}
	}
	return out
}

// roles reads who holds which role and writes what follows from it.
func (s *scan) roles(ctx context.Context) {
	assignments, whole := listed[assignmentProps](ctx, s, "Microsoft.Authorization/roleAssignments", authorizationVersion)
	roles, definitions, wholeRoles := s.roleDefinitions(ctx, assignments)

	in := rbac.Input{Subscription: s.source.ID, Account: s.account, Roles: roles,
		Denies: s.denyAssignments(ctx), Resources: s.access.resources, Totals: s.totals()}
	kinds := map[string]string{} // principal type by object id
	owners, workloadOwners := map[string]bool{}, map[string]bool{}
	sub := "/subscriptions/" + s.source.ID
	for _, a := range assignments {
		p := a.Properties
		id := strings.ToLower(p.PrincipalID)
		if !guid.MatchString(id) {
			continue
		}
		scope := strings.ToLower(p.Scope)
		kinds[id] = p.PrincipalType
		in.Assignments = append(in.Assignments, rbac.Assignment{Scope: scope, Role: lastPart(p.Role), Principal: id,
			Condition: model.Short(p.Condition, 500)})
		above := scope == sub || scope == "/" || strings.HasPrefix(scope, "/providers/microsoft.management/managementgroups/")
		// A condition on Owner limits what its holder may grant, not that they own.
		if above && lastPart(p.Role) == ownerRole {
			owners[id] = true
			if p.PrincipalType == "ServicePrincipal" {
				workloadOwners[id] = true
			}
		}
	}
	res := rbac.Evaluate(in)

	if whole {
		s.b.Set(s.account, model.PropAzureOwners, len(owners))
		s.b.Set(s.account, model.PropAzureWorkloadOwners, len(workloadOwners))
	}
	if wholeRoles {
		custom := 0
		for _, r := range definitions {
			allows := slices.ContainsFunc(r.Properties.Permissions, func(p rbac.Permissions) bool { return slices.Contains(p.Actions, "*") })
			if r.Properties.Type == "CustomRole" && allows {
				custom++
			}
		}
		s.b.Set(s.account, model.PropAzureCustomOwnerRoles, custom)
	}
	s.identityNodes(res, kinds, whole)
	for _, e := range res.Edges {
		s.b.Link(e.From, e.Type, e.To, e.Properties)
	}
}

// identityNodes adds a node for every identity that was seen. Those of the
// subscription are resources. A user, a group or an application is only named
// by its object id in Azure's answers, so it is a stub: named, not read.
func (s *scan) identityNodes(res rbac.Result, kinds map[string]string, haveAssignments bool) {
	ids := maps.Clone(kinds)
	for id := range s.identities {
		ids[id] = ids[id]
	}
	for id := range res.Principals {
		ids[id] = ids[id]
	}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		node := rbac.NodeID(id)
		props := map[string]any{model.PropProvider: model.SourceAzure, model.PropAccount: s.source.ID,
			model.PropIdentityKind: model.IdentityServiceAccount}
		right, judged := res.Principals[id]
		// An administrator has nothing left to gain, so it does not escalate.
		switch {
		case right.Admin:
			props[model.PropAdmin], props[model.PropEscalates] = true, false
		case right.Escalates:
			props[model.PropEscalates] = true
			props[model.PropEscalation] = right.How
		}
		m := s.identities[id]
		if m == nil || !m.listed {
			label := cmp.Or(kinds[id], "principal") + " " + id
			switch kinds[id] {
			case "User":
				props[model.PropIdentityKind] = model.IdentityUser
			case "Group", "ForeignGroup":
				props[model.PropIdentityKind] = model.IdentityGroup
			}
			// Only a person can sign in to the portal.
			if m != nil || kinds[id] == "ServicePrincipal" || props[model.PropIdentityKind] == model.IdentityGroup {
				props[model.PropConsoleAccess] = false
			}
			if strings.HasPrefix(kinds[id], "Foreign") {
				props[model.PropExternal] = true
			}
			if m != nil {
				label = m.name
				if m.clientID != "" {
					props[model.PropSignInName] = m.clientID
				}
			}
			props[model.PropStub] = true
			s.b.Add(model.Node{ID: node, Type: model.NodeIdentity, Label: model.Short(label, maxName), Properties: props})
			continue
		}
		// What is not there is only "no" when every assignment and role was read.
		if haveAssignments && (!judged || right.Complete) {
			if !right.MaybeAdmin {
				props[model.PropAdmin] = right.Admin
			}
			if !right.Admin && !right.Escalates && !right.MaybeEscalates {
				props[model.PropEscalates] = false
			}
		}
		if m.clientID != "" {
			props[model.PropSignInName] = m.clientID
		}
		if m.resource.Location != "" {
			props[model.PropRegion] = strings.ToLower(m.resource.Location)
		}
		props[model.PropConsoleAccess] = false
		props[model.PropAzureManagedIdentities] = "system"
		props[model.PropNativeType] = "Microsoft.ManagedIdentity/identities"
		if !m.system {
			props[model.PropAzureManagedIdentities] = "user"
			props[model.PropNativeType] = "Microsoft.ManagedIdentity/userAssignedIdentities"
		}
		// The identity of a resource can not be given a federated credential.
		if m.haveSubjects || m.system {
			props[model.PropFederatedSubjects] = orEmpty(m.subjects)
		}
		if tags := tagList(m.resource.Tags); len(tags) > 0 {
			props[model.PropTags] = tags
		}
		s.b.Add(model.Node{ID: node, Type: model.NodeIdentity, Label: model.Short(m.name, maxName), Properties: props})
		if !m.system {
			s.b.Link(s.account, model.EdgeContains, node, nil)
		}
	}
}
