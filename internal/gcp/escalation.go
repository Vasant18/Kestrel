package gcp

// What follows from the grants: who escalates by way of another account, and
// which grants become one edge.

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// spread marks who escalates by becoming a service account that is an
// administrator or escalates itself, and who may: the way is on a condition, or
// something about it was not read.
func (e *evaluation) spread(r *result) {
	byEmail := map[string]target{}
	for _, t := range e.targets {
		if t.kind == tServiceAccount {
			byEmail[strings.ToLower(t.email)] = t
		}
	}
	strong, maybe := map[string]bool{}, map[string]bool{} // node ids of service accounts
	unseen := false                                       // who may become a strong account is not known
	mark := func(a *actor) {
		if a.kind != typeAccount || !a.escalates && !a.might && !a.unsure {
			return
		}
		node := a.node
		t, listed := byEmail[strings.ToLower(a.email)]
		if listed {
			node = t.node
		}
		if a.escalates {
			strong[node] = true
		} else {
			maybe[node] = true
		}
		// The policy that says who may act as an account is in its project.
		home, _ := homeOf(a.email, e.number)
		if (home == e.project || home == "this") && (!listed || t.policy == nil) {
			unseen = true
		}
	}
	for _, a := range r.actors {
		mark(a)
	}
	changed := true
	// way takes one step from an actor to an account.
	way := func(a *actor, to, cond string) {
		switch {
		case a == nil || a.escalates:
		case strong[to] && cond == "":
			a.escalates = true
			a.escalation = append(a.escalation, "can become a service account that can")
			changed = true
			mark(a)
		case (strong[to] || maybe[to]) && !a.might:
			a.might = true
			changed = true
			mark(a)
		}
	}
	for changed {
		changed = false
		for _, g := range r.grants {
			if g.typ == model.EdgeCanAssume {
				way(r.actors[g.from], g.to, g.cond)
			}
		}
		for _, node := range slices.Sorted(maps.Keys(r.trust)) {
			for _, p := range r.trust[node] {
				way(r.actors[p.member], node, "")
			}
		}
	}
	r.strong, r.maybe = strong, maybe
	if unseen {
		for _, a := range r.actors {
			a.might = true
		}
	}
}

func (r *result) grantsFrom(member string) []grant {
	var out []grant
	for _, g := range r.grants {
		if g.from == member {
			out = append(out, g)
		}
	}
	return out
}

// collapse puts one edge to the project in place of the edges of one principal
// to the stores of a type, when there are very many and they are every node of
// the type: the edge stands for all of them.
func collapse(grants []grant, stores map[model.NodeType]int) []grant {
	var out []grant
	found := map[model.EdgeType]map[model.NodeType][]grant{model.EdgeCanRead: {}, model.EdgeCanWrite: {}}
	for _, g := range grants {
		if found[g.typ] == nil || g.store == "" {
			out = append(out, g)
			continue
		}
		found[g.typ][g.store] = append(found[g.typ][g.store], g)
	}
	for _, typ := range []model.EdgeType{model.EdgeCanRead, model.EdgeCanWrite} {
		for _, node := range slices.Sorted(maps.Keys(found[typ])) {
			list := found[typ][node]
			// One edge to the project would claim those it does not reach.
			if len(list) <= maxStoreEdges || len(list) < stores[node] {
				out = append(out, list...)
				continue
			}
			one := grant{from: list[0].from, typ: typ, allOf: node, via: list[0].via}
			for _, g := range list {
				one.cond = cmp.Or(one.cond, g.cond)
			}
			out = append(out, one)
		}
	}
	return out
}
