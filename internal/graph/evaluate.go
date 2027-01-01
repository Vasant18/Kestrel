package graph

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

const (
	maxFindings = 2_000 // of one rule
	maxNames    = 5     // in one warning
	staleAfter  = 7 * 24 * time.Hour
)

// Evaluation is what the rules say about the newest scans of a workspace.
type Evaluation struct {
	ID       int64           `json:"-"`
	TakenAt  time.Time       `json:"taken_at"`
	Complete bool            `json:"complete"`
	Warnings []string        `json:"warnings"`
	Sources  []SourceState   `json:"sources"`
	Findings []model.Finding `json:"findings"`
	Checks   []model.Check   `json:"checks"`
	Cuts     []Cut           `json:"cuts"`
	// Resolved is what the evaluation before this one found and this one did not.
	Resolved []model.Finding `json:"resolved"`
}

// SourceState is one scan that an evaluation used.
type SourceState struct {
	model.Source
	TakenAt  time.Time `json:"taken_at"`
	Complete bool      `json:"complete"`
	Nodes    int       `json:"nodes"`
}

// Open returns the findings that no exception accepts.
func (e *Evaluation) Open() []model.Finding {
	return slices.DeleteFunc(slices.Clone(e.Findings), func(f model.Finding) bool { return f.Accepted != "" })
}

// Judge merges the scans and applies the rules. Every warning of a scan means
// something was not seen, so any one makes the evaluation incomplete.
func Judge(scans []model.Scan, set *rules.Set, at time.Time) (*Graph, *Evaluation) {
	g := Assemble(scans)
	e := Evaluate(g, set, at)
	var seen []string
	if len(scans) == 0 {
		seen = append(seen, "nothing has been scanned")
	}
	for _, s := range scans {
		prefix := ""
		if len(scans) > 1 {
			prefix = sourceName(s.Source) + ": "
		}
		for _, w := range s.Warnings {
			seen = append(seen, prefix+w)
		}
		if age := at.Sub(s.TakenAt); age > staleAfter {
			seen = append(seen, fmt.Sprintf("%s was last scanned %d days ago", sourceName(s.Source), int(age.Hours()/24)))
		}
		e.Complete = e.Complete && s.Complete
		e.Sources = append(e.Sources, SourceState{Source: s.Source, TakenAt: s.TakenAt.UTC(), Complete: s.Complete, Nodes: len(s.Nodes)})
	}
	e.Complete = e.Complete && len(seen) == 0
	e.Warnings = append(seen, e.Warnings...)
	return g, e
}

func sourceName(s model.Source) string {
	return s.Kind + " " + cmp.Or(s.Label, s.ID)
}

// evaluator collects the results of one evaluation.
type evaluator struct {
	g        *Graph
	at       time.Time
	findings []model.Finding
	checks   []model.Check
	warnings []string
	matches  []ruleMatch // of the path rules
}

// Evaluate applies every static, posture and path rule to the graph. Complete is
// false when something could not be judged, and the warnings then say what.
func Evaluate(g *Graph, set *rules.Set, at time.Time) *Evaluation {
	e := &evaluator{g: g, at: at.UTC(), warnings: slices.Clone(g.limits)}
	e.static(set.Static)
	for i := range set.Posture {
		e.posture(&set.Posture[i])
	}
	p := newPaths(g, at)
	for i := range set.Paths {
		e.path(p, &set.Paths[i])
	}
	complete := len(e.warnings) == 0
	// An exception that has no use is worth a word but hides nothing.
	e.accept(set.Exceptions)
	cuts := e.cuts(p)
	slices.SortFunc(e.findings, func(a, b model.Finding) int {
		return cmp.Or(
			cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.ResourceLabel, b.ResourceLabel),
			cmp.Compare(a.ID, b.ID),
		)
	})
	slices.SortFunc(e.checks, func(a, b model.Check) int { return cmp.Compare(a.RuleID, b.RuleID) })
	return &Evaluation{
		TakenAt: e.at, Complete: complete, Warnings: e.warnings,
		Findings: e.findings, Checks: e.checks, Cuts: cuts,
	}
}

func (e *evaluator) warn(format string, args ...any) {
	e.warnings = append(e.warnings, fmt.Sprintf(format, args...))
}

// add keeps a finding about a node, up to a limit.
func (e *evaluator) add(check *model.Check, node model.Node, f model.Finding) {
	check.Failed++
	if check.Failed > maxFindings {
		if check.Failed == maxFindings+1 {
			e.warn("%s has more than %d findings; the rest are left out", f.RuleID, maxFindings)
		}
		return
	}
	f.Resource = node.ID
	f.ResourceLabel = nameOf(node, node.ID)
	f.ResourceType = node.Type
	f.Source = e.g.Source(node.ID)
	f.DetectedAt = e.at
	e.findings = append(e.findings, f)
}

// posture judges every resource of the rule's type by itself.
func (e *evaluator) posture(r *rules.PostureRule) {
	check := model.Check{RuleID: r.ID}
	var unknown []string
	missing := ""
	for _, n := range e.g.NodesOfType(r.Resource) {
		if isStub(n) || r.Provider != "" && providerOf(n) != r.Provider && !scannedAsHost(r, n) {
			continue
		}
		answer, property := JudgePosture(r, n, e.at)
		switch answer {
		case Fails:
			e.add(&check, n, model.Finding{
				ID: r.ID + ":" + hash(n.ID), RuleID: r.ID, Severity: r.Severity, Title: r.Title,
				Description: DescribePosture(r, n), Path: []string{n.ID},
				Category: r.Category, Fix: r.Fix, Controls: r.Controls,
			})
		case Passes:
			check.Passed++
		case NotJudged:
			check.Unknown++
			unknown = append(unknown, nameOf(n, n.ID))
			missing = cmp.Or(missing, property)
		}
	}
	if len(unknown) > 0 {
		e.warn("%s could not be judged for %s: %s is not known", r.ID, names(unknown), missing)
	}
	e.checks = append(e.checks, check)
}

// scannedAsHost lets the rules for hosts judge a machine that a cloud describes
// too: the node of both keeps the cloud as its provider.
func scannedAsHost(r *rules.PostureRule, n model.Node) bool {
	return r.Provider == model.SourceHost && model.Bool(n.Properties, model.PropHostScanned)
}

// Verdict is the result of one rule for one resource.
type Verdict int

const (
	DoesNotApply Verdict = iota
	Passes
	Fails
	NotJudged
)

// JudgePosture judges one resource. missing names the property whose absence left
// it not judged.
func JudgePosture(r *rules.PostureRule, n model.Node, at time.Time) (v Verdict, missing string) {
	get := rules.Properties(n.Properties)
	applies, unsure := rules.All(r.Applies, get, at)
	if applies == rules.No {
		return DoesNotApply, ""
	}
	wrong, missing := rules.All(r.Where, get, at)
	switch {
	case wrong == rules.No:
		return Passes, ""
	case applies == rules.Unknown:
		return NotJudged, unsure
	case wrong == rules.Unknown:
		return NotJudged, missing
	}
	return Fails, ""
}

// DescribePosture says what was seen on the resource, and why it matters.
func DescribePosture(r *rules.PostureRule, n model.Node) string {
	var facts []string
	for _, p := range rules.PropertiesOf(r.Where) {
		if v, ok := n.Properties[p]; ok {
			facts = append(facts, p+" is "+value(v))
		}
	}
	text := typeName(n.Type, 1) + " " + nameOf(n, n.ID)
	if len(facts) > 0 {
		text += ": " + strings.Join(facts, ", ")
	}
	text = strings.ToUpper(text[:1]) + text[1:] + "."
	if r.Why != "" {
		text += " " + r.Why
	}
	return text
}

func value(v any) string {
	list := model.Strings(map[string]any{"": v}, "")
	if len(list) > 0 {
		return model.Short(names(list), 200)
	}
	switch v := v.(type) {
	case bool, int, int64, float64:
		return fmt.Sprint(v)
	case string:
		if v == "" {
			return "empty"
		}
		return model.Short(v, 200)
	}
	return "empty"
}

func providerOf(n model.Node) string {
	return cmp.Or(model.String(n.Properties, model.PropProvider), model.ResourceKind(n.ID))
}

// accept marks the findings that an exception covers.
func (e *evaluator) accept(exceptions []rules.Exception) {
	at := map[string]int{}
	for i, c := range e.checks {
		at[c.RuleID] = i
	}
	for i := range exceptions {
		x := &exceptions[i]
		matched := false
		for j := range e.findings {
			f := &e.findings[j]
			if !x.Covers(f.RuleID, f.Resource) {
				continue
			}
			matched = true
			if x.Expired(e.at) || f.Accepted != "" {
				continue
			}
			f.Accepted = x.Reason
			if c, ok := at[f.RuleID]; ok {
				e.checks[c].Failed--
				e.checks[c].Accepted++
			}
		}
		switch {
		case !matched:
			e.warn("the exception for %s on %s matches no finding", x.Rule, x.Resource)
		case x.Expired(e.at):
			e.warn("the exception for %s on %s ended on %s", x.Rule, x.Resource, x.Until)
		}
	}
}

// hash shortens an id for a finding id. It is the same from scan to scan.
func hash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:6])
}

// names lists at most maxNames of them.
func names(all []string) string {
	if len(all) <= maxNames {
		return strings.Join(all, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(all[:maxNames], ", "), len(all)-maxNames)
}

// and joins with commas, and "and" before the last.
func and(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

var typeNames = map[model.NodeType][2]string{
	model.NodeInternet: {"internet", "internet"}, model.NodeAccount: {"account", "accounts"},
	model.NodeNetwork: {"network", "networks"}, model.NodeFirewall: {"firewall", "firewalls"},
	model.NodeLoadBalancer: {"load balancer", "load balancers"}, model.NodeMachine: {"machine", "machines"},
	model.NodeContainer: {"container", "containers"}, model.NodeWorkload: {"workload", "workloads"},
	model.NodeFunction: {"function", "functions"}, model.NodeCluster: {"cluster", "clusters"},
	model.NodeNamespace: {"namespace", "namespaces"}, model.NodeImage: {"image", "images"},
	model.NodeRegistry: {"registry", "registries"}, model.NodeIdentity: {"identity", "identities"},
	model.NodeAccessKey: {"access key", "access keys"}, model.NodeBucket: {"bucket", "buckets"},
	model.NodeDatabase: {"database", "databases"}, model.NodeDisk: {"disk", "disks"},
	model.NodeSnapshot: {"snapshot", "snapshots"}, model.NodeSecretStore: {"stored secret", "stored secrets"},
	model.NodeKey: {"key", "keys"}, model.NodeQueue: {"queue", "queues"},
	model.NodeAIService: {"AI service", "AI services"}, model.NodeCVE: {"vulnerability", "vulnerabilities"},
	model.NodeSecret: {"secret", "secrets"}, model.NodeHostPath: {"host path", "host paths"},
	model.NodeDataClass: {"class of data", "classes of data"}, model.NodeRepository: {"repository", "repositories"},
	model.NodeCodeIssue: {"code issue", "code issues"},
}

func typeName(t model.NodeType, count int) string {
	n, ok := typeNames[t]
	switch {
	case !ok:
		return strings.ToLower(string(t))
	case count == 1:
		return n[0]
	}
	return n[1]
}
