package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Full control is these and everything else on any resource. Each probe is one
// way a policy that grants less than all gives itself away.
var adminProbes = []string{
	"iam:createpolicyversion", "iam:attachrolepolicy", "iam:createaccesskey",
	"ec2:runinstances", "s3:putbucketpolicy", "anyservice:anyaction",
}

func actorOf(id *Identity, account string) actor {
	return actor{arn: id.ARN, account: cmp.Or(id.Account, account), kind: id.Kind}
}

func (e *evaluator) scopeOf(id *Identity) *scope {
	return &scope{identity: id.Policies, boundary: id.Boundary, root: id.Kind == model.IdentityRoot, found: e.found}
}

func serviceLinked(id *Identity) bool {
	return id.Kind == model.IdentityRole && strings.Contains(id.ARN, ":role/aws-service-role/")
}

// may reports whether an Allow of the identity names any permission of the service.
func may(id *Identity, service string) bool {
	if id.Kind == model.IdentityRoot {
		return true
	}
	for _, d := range id.Policies {
		for i := range d.statements {
			s := &d.statements[i]
			if !s.allow {
				continue
			}
			if s.notAction {
				return true
			}
			for _, a := range s.actions {
				prefix, _, ok := strings.Cut(a, ":")
				if !ok || glob(prefix, service) {
					return true
				}
			}
		}
	}
	return false
}

// does asks whether the identity may use every one of the permissions on a set.
func (e *evaluator) does(id *Identity, actions []string, set, skip string) grant {
	sc := e.scopeOf(id)
	out := grant{level: yes}
	for _, a := range actions {
		service, _, _ := strings.Cut(a, ":")
		if !may(id, service) {
			return grant{}
		}
		r := request{who: actorOf(id, e.in.Account), action: strings.ToLower(a), resourceAccount: e.in.Account}
		out = least(out, sc.can(r, set, skip))
		if out.level == no {
			return grant{}
		}
	}
	return out
}

func (e *evaluator) admin(id *Identity) grant {
	if id.Kind == model.IdentityRoot {
		return grant{level: yes}
	}
	sc := e.scopeOf(id)
	out := grant{level: yes}
	for _, a := range adminProbes {
		r := request{who: actorOf(id, e.in.Account), action: a, resourceAccount: e.in.Account}
		out = least(out, sc.can(r, anyARN(e.partition), ""))
		if out.level == no {
			return grant{}
		}
	}
	return out
}

// rights sets admin on every identity, and draws what administrators control.
func (e *evaluator) rights() {
	for _, id := range e.identities {
		g := e.admin(id)
		e.admins[id.Node] = g.level
		switch {
		case g.level == yes:
			e.out.set(id.Node, model.PropAdmin, true)
		case g.level == no && !id.Unread:
			e.out.set(id.Node, model.PropAdmin, false)
		}
		if g.level != no && id.Kind != model.IdentityGroup && !serviceLinked(id) {
			account := model.ResourceID(model.NodeAccount, model.SourceAWS, e.in.Account)
			e.out.link(id.Node, model.EdgeControls, account, "*", g)
		}
	}
}

// escalation finds the known methods the identity has all the permissions for.
func (e *evaluator) escalation(id *Identity) (found []string, unsure bool) {
	iamARN := "arn:" + e.partition + ":iam::" + e.in.Account + ":"
	for _, m := range methods {
		if m.kind != "" && m.kind != id.Kind || m.runs != "" && !e.strongRunner(m.runs, id) {
			continue
		}
		// gains judges the identity without its boundary, which ends here.
		if m.unbinds && (id.Boundary == nil || !e.gains(id)) {
			continue
		}
		set, skip := "", ""
		switch m.on {
		case "self":
			set = id.ARN
		case "user", "policy", "group":
			set, skip = iamARN+m.on+"/*", id.ARN
		default:
			set = strings.NewReplacer("%p", e.partition, "%a", e.in.Account).Replace(m.on)
		}
		switch e.does(id, m.actions, set, skip).level {
		case yes:
			found = append(found, strings.Join(m.actions, "+"))
		case maybe:
			unsure = true
		}
	}

	// Taking over another role: by rewriting who may assume it, or by giving
	// more to one that may be assumed already.
	roles := e.roles
	sc := e.scopeOf(id)
	if !slices.ContainsFunc([]string{"iam:updateassumerolepolicy", "iam:attachrolepolicy", "iam:putrolepolicy"}, sc.allows) {
		roles = nil // each of these needs one of them
	}
	for _, role := range roles {
		if role.Node == id.Node || serviceLinked(role) {
			continue
		}
		rewrite := e.does(id, []string{"iam:UpdateAssumeRolePolicy"}, role.ARN, "").level
		attach := e.does(id, []string{"iam:AttachRolePolicy"}, role.ARN, "").level
		put := e.does(id, []string{"iam:PutRolePolicy"}, role.ARN, "").level
		if rewrite == no && attach == no && put == no {
			continue
		}
		assume := e.does(id, []string{"sts:AssumeRole"}, role.ARN, "").level
		held := e.assumes(id, role).level
		try := func(level answer, name string) {
			switch level {
			case yes:
				found = append(found, name)
			case maybe:
				unsure = true
			}
		}
		switch {
		case !e.strong[role.Node] || rewrite == no:
		case assume == yes:
			try(rewrite, "iam:UpdateAssumeRolePolicy+sts:AssumeRole")
		default:
			try(min(rewrite, e.letIn(id, role)), "iam:UpdateAssumeRolePolicy")
		}
		try(min(attach, rewrite), "iam:AttachRolePolicy+iam:UpdateAssumeRolePolicy")
		try(min(put, rewrite), "iam:PutRolePolicy+iam:UpdateAssumeRolePolicy")
		try(min(attach, held), "iam:AttachRolePolicy+sts:AssumeRole")
		try(min(put, held), "iam:PutRolePolicy+sts:AssumeRole")
	}
	slices.Sort(found)
	return slices.Compact(found), unsure
}

// strongRunner reports whether a powerful role other than the sender's own trusts
// the service.
func (e *evaluator) strongRunner(service string, id *Identity) bool {
	return slices.ContainsFunc(e.runners(service), func(r *Identity) bool { return r.Node != id.Node && e.strong[r.Node] })
}

// gains reports whether the identity has more behind its boundary than full
// control or a way to it.
func (e *evaluator) gains(id *Identity) bool {
	free := *id
	free.Boundary = nil
	if e.admin(&free).level == yes {
		return true
	}
	found, _ := e.escalation(&free)
	more, _ := e.launched(&free, false)
	return len(found)+len(more) > 0
}

// Rounds of the search for powerful roles. A path of the graph is not longer.
const maxChain = 12

// findStrong marks the roles worth taking over: those with full control or not
// all read, those with a known way to more, and those that can take over such a
// role. A round only adds to the roles of the one before.
func (e *evaluator) findStrong() {
	var strong []*Identity
	mark := func(role *Identity) {
		e.strong[role.Node] = true
		strong = append(strong, role)
	}
	for _, role := range e.roles {
		if !serviceLinked(role) && (e.admins[role.Node] != no || role.Unread) {
			mark(role)
		}
	}
	takesOver := func(role *Identity) bool {
		if slices.ContainsFunc(strong, func(to *Identity) bool { return e.assumes(role, to).level == yes }) {
			return true
		}
		if found, _ := e.launched(role, false); len(found) > 0 {
			return true
		}
		found, _ := e.escalation(role)
		return len(found) > 0
	}
	for range maxChain {
		before := len(strong)
		for _, role := range e.roles {
			if !e.strong[role.Node] && !serviceLinked(role) && takesOver(role) {
				mark(role)
			}
		}
		if len(strong) == before {
			return
		}
	}
}

// launched returns the methods by which an identity can hand a powerful role to
// a service that runs its code. With draw it also draws every role it can take
// over that way.
func (e *evaluator) launched(id *Identity, draw bool) (found []string, unsure bool) {
	if !may(id, "iam") {
		return nil, false
	}
	draws := draw && id.Kind != model.IdentityGroup && id.Kind != model.IdentityRoot && !serviceLinked(id)
	type handed struct {
		role *Identity
		g    grant
	}
	passable := map[string][]handed{} // by service, asked once
	pass := func(service string) []handed {
		if roles, asked := passable[service]; asked {
			return roles
		}
		var out []handed
		for _, role := range e.runners(service) {
			if role.Node == id.Node || !draws && !e.strong[role.Node] {
				continue
			}
			r := request{
				who: actorOf(id, e.in.Account), action: "iam:passrole", resource: role.ARN, resourceAccount: e.in.Account,
				extra: map[string]string{"iam:passedtoservice": service + ".amazonaws.com"},
			}
			if g := e.scopeOf(id).decide(&r); g.level != no {
				out = append(out, handed{role, g})
			}
		}
		passable[service] = out
		return out
	}
	for _, l := range launches {
		if len(e.runners(l.service)) == 0 {
			continue
		}
		start := e.does(id, l.actions, "*", "")
		if start.level == no {
			continue
		}
		name := "iam:PassRole+" + strings.Join(l.actions, "+")
		for _, h := range pass(l.service) {
			g := least(h.g, start)
			if draws {
				e.out.link(id.Node, model.EdgeCanAssume, h.role.Node, name, g)
			}
			if e.strong[h.role.Node] {
				if g.level == yes {
					found = append(found, name)
				} else {
					unsure = true
				}
			}
		}
	}
	return found, unsure
}

// escalations sets escalates and escalation on every identity.
func (e *evaluator) escalations() {
	for _, id := range e.identities {
		found, unsure := e.launched(id, true)
		// An administrator has nothing left to gain.
		if e.admins[id.Node] == yes {
			e.out.set(id.Node, model.PropEscalates, false)
			continue
		}
		more, maybeMore := e.escalation(id)
		found = append(found, more...)
		slices.Sort(found)
		switch {
		case len(found) > 0:
			e.out.set(id.Node, model.PropEscalates, true)
			e.out.set(id.Node, model.PropEscalation, slices.Compact(found))
		case !unsure && !maybeMore && !id.Unread:
			e.out.set(id.Node, model.PropEscalates, false)
		}
	}
}
