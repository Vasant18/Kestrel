package graph

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// static applies the static rules to every container and workload.
func (e *evaluator) static(set []rules.StaticRule) {
	checks := make([]model.Check, len(set))
	unknown := make([]map[string][]string, len(set)) // what is not known to names
	for i, r := range set {
		checks[i].RuleID = r.ID
		unknown[i] = map[string][]string{}
	}
	unscanned := map[string][]string{} // scan status to names
	for _, node := range e.g.NodesOfType(model.NodeContainer, model.NodeWorkload) {
		if isStub(node) {
			continue
		}
		c := inspect(e.g, node)
		if status := model.String(node.Properties, model.PropCVEScan); status != model.CVEScanOK {
			status = cmp.Or(status, "not run")
			unscanned[status] = append(unscanned[status], c.name)
		}
		for i, r := range set {
			answer, why := c.judge(r.Conditions)
			switch answer {
			case rules.Yes:
				e.add(&checks[i], node, c.finding(r))
			case rules.No:
				checks[i].Passed++
			case rules.Unknown:
				checks[i].Unknown++
				unknown[i][why] = append(unknown[i][why], c.name)
			}
		}
	}
	for i, r := range set {
		for _, why := range slices.Sorted(maps.Keys(unknown[i])) {
			e.warn("%s could not be judged for %s: %s", r.ID, names(unknown[i][why]), why)
		}
	}
	for _, status := range slices.Sorted(maps.Keys(unscanned)) {
		slices.Sort(unscanned[status])
		e.warn("vulnerability scan %s for: %s", status, names(unscanned[status]))
	}
	e.checks = append(e.checks, checks...)
}

// container is what the rules can ask about one container or workload.
type container struct {
	node           model.Node
	name           string
	exposed        bool
	from           string // where it is reachable from
	scanned        bool
	cve            *model.Edge // the worst one, first by CVE id among equals
	cveSeverity    string
	sensitiveMount *model.Edge
	mountedPath    string
	secret         string // node id
	secretName     string
}

func inspect(g *Graph, node model.Node) container {
	p := node.Properties
	c := container{
		node:    node,
		name:    nameOf(node, node.ID),
		from:    "beyond this host",
		exposed: model.Bool(p, model.PropExposed),
		scanned: model.String(p, model.PropCVEScan) == model.CVEScanOK,
	}
	if node.Type == model.NodeWorkload {
		c.from = "beyond its cluster"
	}
	for _, e := range g.In(node.ID, model.EdgeExposes) {
		if model.String(e.Properties, model.PropScope) == model.ScopeInternet {
			c.from = "the internet"
		}
	}
	// Out is sorted by destination, so the first edge seen is the first by id.
	for _, e := range g.Out(node.ID) {
		switch e.Type {
		case model.EdgeHasCVE:
			s := model.String(e.Properties, model.PropSeverity)
			if s == "" {
				n, _ := g.Node(e.To)
				s = model.String(n.Properties, model.PropSeverity)
			}
			if c.cve == nil || model.SeverityRank(s) > model.SeverityRank(c.cveSeverity) {
				c.cve, c.cveSeverity = &e, s
			}
		case model.EdgeMounts:
			if c.sensitiveMount == nil && sensitive(g, e) {
				c.sensitiveMount, c.mountedPath = &e, g.Label(e.To)
			}
		case model.EdgeHasSecret:
			if c.secret == "" {
				n, _ := g.Node(e.To)
				c.secret, c.secretName = e.To, model.String(n.Properties, model.PropEnvName)
			}
		}
	}
	return c
}

// judge reports whether a rule holds. Unknown means it might: nothing that is
// known speaks against it, and why says what is not known.
func (c container) judge(want rules.Conditions) (answer rules.Truth, why string) {
	answer = rules.Yes
	property := func(name string) rules.Truth {
		v, known := model.KnownBool(c.node.Properties, name)
		switch {
		case !known:
			return rules.Unknown
		case v:
			return rules.Yes
		}
		return rules.No
	}
	present := func(has bool) rules.Truth {
		if has {
			return rules.Yes
		}
		return rules.No
	}
	for _, check := range []struct {
		want *bool
		is   rules.Truth
		why  string
	}{
		{want.InternetExposed, property(model.PropExposed), "whether it can be reached is not known"},
		{want.IsRoot, property(model.PropIsRoot), "whether it runs as root is not known"},
		{want.Privileged, property(model.PropPrivileged), "whether it is privileged is not known"},
		{want.SensitiveMount, present(c.sensitiveMount != nil), ""},
		{want.HasSecret, present(c.secret != ""), ""},
	} {
		if check.want == nil {
			continue
		}
		if check.is == rules.No {
			return rules.No, ""
		}
		if check.is < answer {
			answer, why = check.is, check.why
		}
	}
	if want.MinCVESeverity == "" ||
		c.cve != nil && model.SeverityRank(c.cveSeverity) >= model.SeverityRank(want.MinCVESeverity) {
		return answer, why
	}
	if c.scanned {
		return rules.No, ""
	}
	return rules.Unknown, cmp.Or(why, "there is no vulnerability data")
}

func (c container) finding(r rules.StaticRule) model.Finding {
	want := r.Conditions
	var path, facts []string
	if c.exposed {
		path = append(path, model.InternetID)
		facts = append(facts, "is reachable from "+c.from)
	}
	path = append(path, c.node.ID)
	if want.IsRoot != nil {
		facts = append(facts, "runs as root")
	}
	if want.Privileged != nil {
		facts = append(facts, "is privileged")
	}
	if want.MinCVESeverity != "" {
		path = append(path, c.cve.To)
		detail := c.cveSeverity
		if pkg := model.String(c.cve.Properties, model.PropPackage); pkg != "" {
			detail += " in " + pkg
		}
		facts = append(facts, fmt.Sprintf("has %s (%s)", strings.TrimPrefix(c.cve.To, model.CVENodeID("")), detail))
	}
	if want.SensitiveMount != nil {
		path = append(path, c.sensitiveMount.To)
		fact := "mounts " + c.mountedPath
		if target := model.String(c.sensitiveMount.Properties, model.PropTarget); target != "" {
			fact += " at " + target
		}
		facts = append(facts, fact)
	}
	if want.HasSecret != nil {
		path = append(path, c.secret)
		facts = append(facts, "has a secret in "+cmp.Or(c.secretName, "its environment"))
	}
	id := hash(c.node.ID)
	if container := model.ContainerIDFromNode(c.node.ID); container != "" {
		id = model.ShortID(container)
	}
	return model.Finding{
		ID:          r.ID + ":" + id,
		RuleID:      r.ID,
		Severity:    r.Severity,
		Title:       r.Title,
		Description: c.name + " " + and(facts) + ".",
		Path:        path,
		Fix:         r.Fix,
		Controls:    r.Controls,
	}
}
