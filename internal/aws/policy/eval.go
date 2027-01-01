package policy

import (
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// How a principal element names the sender.
type named int

const (
	notNamed     named = iota
	accountNamed       // the sender's account, which leaves the choice to its IAM policies
	directlyNamed
)

func (p principals) names(who actor) named {
	if p.any {
		return directlyNamed
	}
	if who.anonymous {
		return notNamed
	}
	out := notNamed
	for _, v := range p.aws {
		switch {
		case who.arn != "" && v == who.arn:
			return directlyNamed
		case v == who.account || isRootOf(v, who.account):
			out = accountNamed
		}
	}
	return out
}

func isRootOf(arn, account string) bool {
	parts := strings.SplitN(arn, ":", 6)
	return len(parts) == 6 && parts[2] == "iam" && parts[4] == account && parts[5] == "root"
}

// expand fills in the policy variables that are known. sure is false when one is
// left, which then stands for anything.
func expand(pattern string, who actor) (out string, sure bool) {
	if !strings.Contains(pattern, "${") {
		return pattern, true
	}
	if who.kind == model.IdentityUser && who.arn != "" {
		pattern = strings.ReplaceAll(pattern, "${aws:username}", who.arn[strings.LastIndexByte(who.arn, '/')+1:])
	}
	sure = true
	for {
		start := strings.Index(pattern, "${")
		if start < 0 {
			return pattern, sure
		}
		end := strings.IndexByte(pattern[start:], '}')
		if end < 0 {
			return pattern, sure
		}
		pattern, sure = pattern[:start]+"*"+pattern[start+end+1:], false
	}
}

// judge says whether a statement applies to a request, leaving the principal
// aside. attached is set for a policy on the resource itself, where a statement
// that names no resource means that one.
func (s *statement) judge(r *request, attached bool) (answer, []string) {
	if matchAction(s.actions, r.action) == s.notAction {
		return no, nil
	}
	sure := true
	if len(s.resources) == 0 {
		if !attached {
			return no, nil
		}
	} else {
		matched := false
		for _, pattern := range s.resources {
			p, known := expand(pattern, r.who)
			if matchARN(p, r.resource) {
				matched, sure = true, known
				if known {
					break
				}
			}
		}
		if matched == s.notResource && (sure || !s.notResource) {
			return no, nil
		}
	}
	result, keys := s.holds(r)
	if result != no && !sure {
		result, keys = maybe, append(keys, "a policy variable")
	}
	return result, keys
}

// grant is what a set of statements gives, with what a maybe hangs on.
type grant struct {
	level answer
	notes []string
}

func (g *grant) add(level answer, notes []string) {
	g.level = max(g.level, level)
	if level == maybe {
		g.notes = append(g.notes, notes...)
	}
}

func least(a, b grant) grant {
	return grant{min(a.level, b.level), append(a.notes, b.notes...)}
}

func most(a, b grant) grant {
	return grant{max(a.level, b.level), append(a.notes, b.notes...)}
}

// scope is the policies that decide one kind of request.
type scope struct {
	identity []Document
	boundary *Document
	root     bool      // the root user needs no policy
	outsider bool      // the sender's own policies were not read
	attached *Document // the policy on the resource
	// delegated is set for KMS keys and role trust: identity policies count
	// only when the policy on the resource hands the choice to the account.
	delegated bool
	// unread is set when the policy on the resource could not be read.
	unread bool
	found  *memo
}

// decide follows AWS's order: a deny anywhere wins; inside one account the
// identity or the resource policy has to allow; between accounts both have to.
func (sc *scope) decide(r *request) grant {
	var denied, identity, bounded, direct, account grant
	for i := range sc.identity {
		for j := range sc.identity[i].statements {
			s := &sc.identity[i].statements[j]
			level, keys := s.judge(r, false)
			if s.allow {
				identity.add(level, keys)
			} else {
				denied.add(level, keys)
			}
		}
	}
	if sc.root {
		identity.level = yes
	}
	if sc.boundary != nil {
		for j := range sc.boundary.statements {
			s := &sc.boundary.statements[j]
			level, keys := s.judge(r, false)
			if s.allow {
				bounded.add(level, keys)
			} else {
				denied.add(level, keys)
			}
		}
		identity = least(identity, bounded)
	}
	if sc.attached != nil {
		for j := range sc.attached.statements {
			s := &sc.attached.statements[j]
			level, keys := s.judge(r, true)
			if level == no {
				continue
			}
			name := s.principals.names(r.who)
			if s.notPrincipal {
				name, level, keys = s.except(r.who, level, keys)
			}
			switch {
			case name == notNamed:
			case !s.allow:
				denied.add(level, keys)
			case name == directlyNamed:
				direct.add(level, keys)
				account.add(level, keys)
			default:
				account.add(level, keys)
			}
		}
	}
	if denied.level == yes {
		return grant{}
	}
	if sc.unread && sc.delegated {
		account.add(maybe, []string{"a resource policy that could not be read"})
	}

	var allowed grant
	switch {
	case r.who.anonymous:
		allowed = direct
	case r.who.account == r.resourceAccount:
		// A role named by its ARN is still held inside its boundary; a user is not.
		if r.who.kind == model.IdentityRole && sc.boundary != nil {
			direct = least(direct, bounded)
		}
		if sc.delegated {
			identity = least(identity, account)
		}
		allowed = most(direct, identity)
	default:
		if sc.outsider {
			identity = grant{level: yes}
		}
		allowed = least(account, identity)
	}
	if allowed.level == yes {
		allowed.notes = nil
	}
	if allowed.level > no && denied.level == maybe {
		allowed.level = maybe
		for _, k := range denied.notes {
			allowed.notes = append(allowed.notes, "a Deny that depends on "+k)
		}
	}
	return allowed
}

// except turns a NotPrincipal element round. AWS spares a sender of a Deny when
// the list has both it and its account.
func (s *statement) except(who actor, level answer, keys []string) (named, answer, []string) {
	listed := s.principals.names(who)
	if s.allow {
		if listed == notNamed {
			return directlyNamed, level, keys
		}
		return notNamed, level, keys
	}
	if listed == notNamed {
		return directlyNamed, level, keys
	}
	hasAccount := slices.ContainsFunc(s.principals.aws, func(v string) bool {
		return v == who.account || isRootOf(v, who.account)
	})
	hasSelf := who.arn == "" || slices.Contains(s.principals.aws, who.arn) || who.kind == model.IdentityRoot
	switch {
	case hasAccount && hasSelf:
		return notNamed, level, keys
	case !hasSelf && slices.ContainsFunc(s.principals.aws, func(v string) bool { return inAccount(v, who.account) }):
		// Others of the account are listed and the sender is not.
		return directlyNamed, level, keys
	}
	// Only the sender, or only its account: AWS says both are needed, and not
	// what happens otherwise.
	return directlyNamed, maybe, append(keys, "NotPrincipal")
}

// inAccount reports whether an ARN names one principal of the account, not the
// account itself.
func inAccount(arn, account string) bool {
	parts := strings.SplitN(arn, ":", 6)
	return len(parts) == 6 && parts[4] == account && parts[5] != "root"
}

// can says whether the sender may do the action on some resource of the set.
// skip leaves names out, like the sender's own. When there are more names than
// are tried and none of those tried is allowed for certain, the answer is maybe.
func (sc *scope) can(r request, set string, skip string) grant {
	var best grant
	if !sc.allows(r.action) {
		return best
	}
	names, cut := sc.names(set, r.action, r.who)
	for _, name := range names {
		if name == skip && skip != "" {
			continue
		}
		r.resource = name
		if g := sc.decide(&r); g.level > best.level {
			best = g
		}
		if best.level == yes {
			return best
		}
	}
	if cut {
		if sc.found != nil {
			sc.found.cut = true
		}
		return grant{maybe, []string{"more resource names than were tried"}}
	}
	return best
}
