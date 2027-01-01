package policy

import (
	"cmp"
	"slices"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	assumeRole        = "sts:assumerole"
	assumeWebIdentity = "sts:assumerolewithwebidentity"
)

// about keeps the statements of a trust policy that are about one of the ways to
// take on the role.
func about(d *Document, actions ...string) Document {
	var out Document
	for _, s := range d.statements {
		if slices.ContainsFunc(actions, func(a string) bool { return matchAction(s.actions, a) != s.notAction }) {
			out.statements = append(out.statements, s)
		}
	}
	return out
}

// assumes says whether an identity of the account can take on a role with
// sts:AssumeRole: the trust policy has to let it, and unless the trust names it,
// its own policies too.
func (e *evaluator) assumes(id *Identity, role *Identity) grant {
	if role.Trust == nil || id.Node == role.Node || id.Kind == model.IdentityGroup || id.Kind == model.IdentityRoot {
		return grant{}
	}
	who := actorOf(id, e.in.Account)
	best := notNamed
	for i := range role.Trust.statements {
		s := &role.Trust.statements[i]
		if s.notPrincipal {
			best = directlyNamed
			break
		}
		best = max(best, s.principals.names(who))
	}
	if best == notNamed || best == accountNamed && !may(id, "sts") && who.account == e.in.Account {
		return grant{}
	}
	sc := e.scopeOf(id)
	sc.attached, sc.delegated = role.Trust, true
	r := request{who: who, action: assumeRole, resource: role.ARN, resourceAccount: cmp.Or(role.Account, e.in.Account)}
	return sc.decide(&r)
}

// letIn says whether the identity could assume the role if its trust policy
// named the identity, which needs no sts:AssumeRole of its own: a Deny still
// counts, and a role is still held inside its boundary.
func (e *evaluator) letIn(id *Identity, role *Identity) answer {
	named := Document{statements: []statement{{
		allow: true, actions: []string{assumeRole}, principals: principals{aws: []string{id.ARN}},
	}}}
	sc := e.scopeOf(id)
	sc.attached, sc.delegated = &named, true
	r := request{who: actorOf(id, e.in.Account), action: assumeRole, resource: role.ARN, resourceAccount: cmp.Or(role.Account, e.in.Account)}
	return sc.decide(&r).level
}

// trust draws who may take on each role.
func (e *evaluator) trust() {
	for _, role := range e.roles {
		if role.Trust == nil {
			if role.Unread {
				e.out.warnings["aws: the trust policy of some roles was not read"] = true
			}
			continue
		}
		for _, id := range e.identities {
			if serviceLinked(id) {
				continue
			}
			e.out.link(id.Node, model.EdgeCanAssume, role.Node, "sts:AssumeRole", e.assumes(id, role))
		}

		account := cmp.Or(role.Account, e.in.Account)
		direct := about(role.Trust, assumeRole)
		o := openTo(&direct, account, e.partition)
		sc := &scope{attached: role.Trust, outsider: true, delegated: true}
		ask := func(who actor) grant {
			return sc.decide(&request{who: who, action: assumeRole, resource: role.ARN, resourceAccount: account})
		}
		for _, arn := range o.principals {
			if who := principalOf(arn); who.account == e.in.Account {
				continue
			} else if g := ask(who); g.level != no {
				e.out.link(e.stub(arn), model.EdgeCanAssume, role.Node, "sts:AssumeRole", g)
			}
		}
		for _, a := range sortedKeys(o.accounts) {
			if a == e.in.Account {
				continue
			}
			arn := "arn:" + e.partition + ":iam::" + a + ":root"
			if g := ask(principalOf(arn)); g.level != no {
				e.out.link(e.stub(arn), model.EdgeCanAssume, role.Node, "sts:AssumeRole", g)
			}
		}
		if o.public || o.publicUnsure {
			// Anyone with an AWS account: judged as a principal of an account
			// that no policy names.
			if g := ask(actor{account: "000000000000", kind: model.IdentityEveryone}); g.level != no {
				e.out.link(e.everyone(), model.EdgeCanAssume, role.Node, "sts:AssumeRole", g)
			}
		}

		web := federated(role.Trust)
		if len(web.subjects) > 0 {
			e.out.set(role.Node, model.PropFederatedSubjects, web.subjects)
		}
		if web.stranger.level != no {
			e.out.link(e.everyone(), model.EdgeCanAssume, role.Node, "sts:AssumeRoleWithWebIdentity", web.stranger)
		}
		switch {
		case o.public || web.open:
			e.out.set(role.Node, model.PropAssumableByAnyone, true)
		case !o.publicUnsure && !web.unsure:
			e.out.set(role.Node, model.PropAssumableByAnyone, false)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
