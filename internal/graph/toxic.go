package graph

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Build turns what the collectors found into a judged snapshot. Every collector
// warning means something was not seen, so any one makes the snapshot
// incomplete.
func Build(nodes []model.Node, edges []model.Edge, collectorWarnings []string, set *rules.Set, at time.Time) *Snapshot {
	g := New()
	for _, n := range nodes {
		g.AddNode(n)
	}
	for _, e := range edges {
		g.AddEdge(e)
	}
	findings, warnings, complete := Evaluate(g, set, at)
	for _, f := range findings {
		if f.Path[0] == model.InternetID {
			g.AddNode(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
		}
	}
	return &Snapshot{
		TakenAt:  at.UTC(),
		Complete: complete && len(collectorWarnings) == 0,
		Warnings: append(slices.Clone(collectorWarnings), warnings...),
		Nodes:    g.Nodes(),
		Edges:    g.Edges(),
		Findings: findings,
	}
}

// Evaluate applies the static rules to every container. complete is false when
// something could not be judged, and warnings then says what.
func Evaluate(g *Graph, set *rules.Set, at time.Time) (findings []model.Finding, warnings []string, complete bool) {
	names := map[string]string{}       // finding id to container name
	unscanned := map[string][]string{} // scan status to container names
	for _, node := range g.NodesOfType(model.NodeContainer) {
		c := inspect(g, node)
		if status := model.String(node.Properties, model.PropCVEScan); status != model.CVEScanOK {
			status = cmp.Or(status, "not run")
			unscanned[status] = append(unscanned[status], c.name)
		}
		for _, r := range set.Static {
			held, missingCVEs := c.judge(r.Conditions)
			if missingCVEs {
				warnings = append(warnings, fmt.Sprintf(
					"%s could not be judged for %s: there is no vulnerability data for it", r.ID, c.name))
			}
			if !held {
				continue
			}
			f := c.finding(r, at)
			names[f.ID] = c.name
			findings = append(findings, f)
		}
	}
	for _, status := range slices.Sorted(maps.Keys(unscanned)) {
		slices.Sort(unscanned[status])
		warnings = append(warnings, fmt.Sprintf("vulnerability scan %s for: %s",
			status, strings.Join(unscanned[status], ", ")))
	}
	slices.SortFunc(findings, func(a, b model.Finding) int {
		return cmp.Or(
			cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(names[a.ID], names[b.ID]),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return findings, warnings, len(warnings) == 0
}

// container is what the rules can ask about one container.
type container struct {
	node           model.Node
	name           string
	exposed        bool
	scanned        bool
	cve            *model.Edge // the worst one, first by CVE id among equals
	cveSeverity    string
	sensitiveMount *model.Edge
	secret         string // node id
	secretName     string
}

func inspect(g *Graph, node model.Node) container {
	p := node.Properties
	c := container{
		node:    node,
		name:    cmp.Or(node.Label, model.ShortID(model.ContainerIDFromNode(node.ID))),
		exposed: model.Bool(p, model.PropExposed),
		scanned: model.String(p, model.PropCVEScan) == model.CVEScanOK,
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
				c.sensitiveMount = &e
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

// sensitive prefers what the mount says over what the path says: the same path
// can be harmless when one container mounts it read-only.
func sensitive(g *Graph, mount model.Edge) bool {
	if v, ok := mount.Properties[model.PropSensitive].(bool); ok {
		return v
	}
	n, _ := g.Node(mount.To)
	return model.Bool(n.Properties, model.PropSensitive)
}

// judge reports whether a rule holds. missingCVEs means it might: everything
// else holds, but there is no vulnerability data to settle the last condition.
func (c container) judge(want rules.Conditions) (held, missingCVEs bool) {
	p := c.node.Properties
	for _, check := range []struct {
		want *bool
		has  bool
	}{
		{want.InternetExposed, c.exposed},
		{want.IsRoot, model.Bool(p, model.PropIsRoot)},
		{want.Privileged, model.Bool(p, model.PropPrivileged)},
		{want.SensitiveMount, c.sensitiveMount != nil},
		{want.HasSecret, c.secret != ""},
	} {
		if check.want != nil && *check.want && !check.has {
			return false, false
		}
	}
	if want.MinCVESeverity == "" {
		return true, false
	}
	if c.cve != nil && model.SeverityRank(c.cveSeverity) >= model.SeverityRank(want.MinCVESeverity) {
		return true, false
	}
	return false, !c.scanned
}

func (c container) finding(r rules.StaticRule, at time.Time) model.Finding {
	want := r.Conditions
	var path, facts []string
	if c.exposed {
		path = append(path, model.InternetID)
		facts = append(facts, "is reachable from beyond this host")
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
		fact := "mounts " + strings.TrimPrefix(c.sensitiveMount.To, model.HostPathNodeID(""))
		if target := model.String(c.sensitiveMount.Properties, model.PropTarget); target != "" {
			fact += " at " + target
		}
		facts = append(facts, fact)
	}
	if want.HasSecret != nil {
		path = append(path, c.secret)
		facts = append(facts, "has a secret in "+cmp.Or(c.secretName, "its environment"))
	}
	description := c.name + " " + facts[len(facts)-1]
	if len(facts) > 1 {
		description = c.name + " " + strings.Join(facts[:len(facts)-1], ", ") + " and " + facts[len(facts)-1]
	}
	return model.Finding{
		ID:          r.ID + ":" + model.ShortID(model.ContainerIDFromNode(c.node.ID)),
		RuleID:      r.ID,
		Severity:    r.Severity,
		Title:       r.Title,
		Description: description + ".",
		Path:        path,
		DetectedAt:  at.UTC(),
	}
}
