// Package rules loads and checks Kestrel's detection rules and judges their
// conditions.
package rules

import (
	"bytes"
	"cmp"
	"embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Vasant18/Kestrel/internal/model"
)

//go:embed builtin/*.yaml
var builtin embed.FS

const (
	maxFileSize = 1 << 20
	maxHops     = 8
	// MaxPathEdges is the longest path a rule may describe.
	MaxPathEdges = 12
)

type Set struct {
	Extends string   `yaml:"extends"` // "builtin", or empty to replace the built-in rules
	Disable []string `yaml:"disable"`

	Static     []StaticRule   `yaml:"static_rules"`
	Posture    []PostureRule  `yaml:"posture_rules"`
	Paths      []PathRule     `yaml:"path_rules"`
	Runtime    []RuntimeRule  `yaml:"runtime_rules"`
	Activity   []ActivityRule `yaml:"activity_rules"`
	Exceptions []Exception    `yaml:"exceptions"`
}

// Controls maps a framework to the ids of the controls a rule helps to judge.
type Controls map[string][]string

type StaticRule struct {
	ID         string     `yaml:"id"`
	Severity   string     `yaml:"severity"`
	Title      string     `yaml:"title"`
	Conditions Conditions `yaml:"conditions"`
	Fix        string     `yaml:"fix"`
	Controls   Controls   `yaml:"controls"`
}

// Conditions that are set must all hold for a container or workload.
type Conditions struct {
	InternetExposed *bool  `yaml:"internet_exposed"`
	IsRoot          *bool  `yaml:"is_root"`
	Privileged      *bool  `yaml:"privileged"`
	SensitiveMount  *bool  `yaml:"sensitive_mount"`
	HasSecret       *bool  `yaml:"has_secret"`
	MinCVESeverity  string `yaml:"min_cve_severity"`
}

// PostureRule judges every resource of one type by itself.
type PostureRule struct {
	ID        string         `yaml:"id"`
	Severity  string         `yaml:"severity"`
	Category  string         `yaml:"category"`
	Title     string         `yaml:"title"`
	Why       string         `yaml:"why"`
	Resource  model.NodeType `yaml:"resource"`
	Provider  string         `yaml:"provider"`
	Applies   []Condition    `yaml:"applies"`
	Where     []Condition    `yaml:"where"` // what is wrong
	Fix       string         `yaml:"fix"`
	Controls  Controls       `yaml:"controls"`
	Admission bool           `yaml:"admission"` // also judged when a pod is created
}

// PathRule describes a chain of resources an attacker can move along.
type PathRule struct {
	ID       string   `yaml:"id"`
	Severity string   `yaml:"severity"`
	Title    string   `yaml:"title"`
	Why      string   `yaml:"why"`
	Path     []Step   `yaml:"path"`
	Fix      string   `yaml:"fix"`
	Controls Controls `yaml:"controls"`
}

// Step is where a path starts, a move, or, with Has, a weakness that the
// resource just reached must have.
type Step struct {
	Edge    []model.EdgeType `yaml:"edge"`
	Node    []model.NodeType `yaml:"node"`
	Where   []Condition      `yaml:"where"`
	Hops    int              `yaml:"hops"` // edges this step may use; 1 when not given
	Subject bool             `yaml:"subject"`
	Has     *Has             `yaml:"has"`
}

type Has struct {
	Edge  model.EdgeType `yaml:"edge"`
	Where []Condition    `yaml:"where"` // of the edge, then of the node it leads to
}

// RuntimeRule matches a kernel event. Every kind of match that is set must hold.
type RuntimeRule struct {
	ID             string   `yaml:"id"`
	Severity       string   `yaml:"severity"`
	Title          string   `yaml:"title"`
	Event          string   `yaml:"event"` // exec, connect or file; exec when not given
	MatchBinaries  []string `yaml:"match_binaries"`
	NotBinaries    []string `yaml:"not_binaries"`
	MatchPaths     []string `yaml:"match_paths"`
	MatchPorts     []int    `yaml:"match_ports"`
	MatchAddresses []string `yaml:"match_addresses"`

	prefixes []netip.Prefix
}

// ActivityRule matches an entry of an audit log. With Count it matches only when
// one actor did it that often within WithinMinutes.
type ActivityRule struct {
	ID            string              `yaml:"id"`
	Severity      string              `yaml:"severity"`
	Title         string              `yaml:"title"`
	Provider      string              `yaml:"provider"`
	Actions       []string            `yaml:"actions"` // may use * and ?
	Where         []ActivityCondition `yaml:"where"`
	Count         int                 `yaml:"count"`
	WithinMinutes int                 `yaml:"within_minutes"`
	Fix           string              `yaml:"fix"`
	Controls      Controls            `yaml:"controls"`
}

type ActivityCondition struct {
	Field   string   `yaml:"field"`
	Is      any      `yaml:"is"`
	Not     any      `yaml:"not"`
	Matches []string `yaml:"matches"`
}

// Exception accepts findings that are known and wanted.
type Exception struct {
	Rule     string `yaml:"rule"`
	Resource string `yaml:"resource"` // node id; may use *
	Reason   string `yaml:"reason"`
	Until    string `yaml:"until"` // 2027-06-30; the last day it holds
}

// Kinds of rule.
const (
	KindStatic   = "static"
	KindPosture  = "posture"
	KindPath     = "path"
	KindRuntime  = "runtime"
	KindActivity = "activity"
)

// Info is what every rule has.
type Info struct {
	ID       string              `json:"id"`
	Kind     string              `json:"kind"`
	Severity string              `json:"severity"`
	Title    string              `json:"title"`
	Category string              `json:"category,omitempty"`
	Provider string              `json:"provider,omitempty"`
	Fix      string              `json:"fix,omitempty"`
	Controls map[string][]string `json:"controls,omitempty"`
}

// All lists every rule, sorted by id.
func (s *Set) All() []Info {
	var out []Info
	for _, r := range s.Static {
		out = append(out, Info{ID: r.ID, Kind: KindStatic, Severity: r.Severity, Title: r.Title, Fix: r.Fix, Controls: r.Controls})
	}
	for _, r := range s.Posture {
		out = append(out, Info{ID: r.ID, Kind: KindPosture, Severity: r.Severity, Title: r.Title, Category: r.Category, Provider: r.Provider, Fix: r.Fix, Controls: r.Controls})
	}
	for _, r := range s.Paths {
		out = append(out, Info{ID: r.ID, Kind: KindPath, Severity: r.Severity, Title: r.Title, Fix: r.Fix, Controls: r.Controls})
	}
	for _, r := range s.Runtime {
		out = append(out, Info{ID: r.ID, Kind: KindRuntime, Severity: r.Severity, Title: r.Title})
	}
	for _, r := range s.Activity {
		out = append(out, Info{ID: r.ID, Kind: KindActivity, Severity: r.Severity, Title: r.Title, Provider: r.Provider, Fix: r.Fix, Controls: r.Controls})
	}
	slices.SortFunc(out, func(a, b Info) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Builtin returns the rules that come with Kestrel.
func Builtin() (*Set, error) {
	files, err := builtin.ReadDir("builtin")
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	all := &Set{}
	for _, f := range files {
		data, err := builtin.ReadFile("builtin/" + f.Name())
		if err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		s, err := decode(data)
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", f.Name(), err)
		}
		all.add(s)
	}
	if err := all.check(); err != nil {
		return nil, fmt.Errorf("rules: built-in: %w", err)
	}
	return all, nil
}

func (s *Set) add(o *Set) {
	s.Static = append(s.Static, o.Static...)
	s.Posture = append(s.Posture, o.Posture...)
	s.Paths = append(s.Paths, o.Paths...)
	s.Runtime = append(s.Runtime, o.Runtime...)
	s.Activity = append(s.Activity, o.Activity...)
	s.Exceptions = append(s.Exceptions, o.Exceptions...)
}

// Load reads a rules file. An empty path loads the built-in rules.
func Load(file string) (*Set, error) {
	if file == "" {
		return Builtin()
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("rules: %s is larger than 1 MiB", file)
	}
	return Parse(data)
}

// Parse reads rules and refuses anything it would otherwise ignore.
func Parse(data []byte) (*Set, error) {
	s, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	switch s.Extends {
	case "":
		if len(s.Disable) > 0 {
			return nil, errors.New("rules: disable needs extends: builtin")
		}
	case "builtin":
		base, err := Builtin()
		if err != nil {
			return nil, err
		}
		if err := base.drop(s.Disable); err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		base.add(s)
		s = base
	default:
		return nil, fmt.Errorf("rules: extends can only be builtin, not %q", s.Extends)
	}
	if err := s.check(); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return s, nil
}

func decode(data []byte) (*Set, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var s Set
	if err := dec.Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file holds no rules")
		}
		return nil, err
	}
	if err := dec.Decode(new(Set)); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one YAML document is allowed")
	}
	return &s, nil
}

// drop removes the rules named in ids.
func (s *Set) drop(ids []string) error {
	known := map[string]bool{}
	for _, r := range s.All() {
		known[r.ID] = true
	}
	for _, id := range ids {
		if !known[id] {
			return fmt.Errorf("disable: there is no built-in rule %q", id)
		}
	}
	off := func(id string) bool { return slices.Contains(ids, id) }
	s.Static = slices.DeleteFunc(s.Static, func(r StaticRule) bool { return off(r.ID) })
	s.Posture = slices.DeleteFunc(s.Posture, func(r PostureRule) bool { return off(r.ID) })
	s.Paths = slices.DeleteFunc(s.Paths, func(r PathRule) bool { return off(r.ID) })
	s.Runtime = slices.DeleteFunc(s.Runtime, func(r RuntimeRule) bool { return off(r.ID) })
	s.Activity = slices.DeleteFunc(s.Activity, func(r ActivityRule) bool { return off(r.ID) })
	return nil
}

var (
	ruleID        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	frameworkName = regexp.MustCompile(`^[a-z0-9.-]{1,32}$`)
)

func (s *Set) check() error {
	all := s.All()
	if len(all) == 0 {
		return errors.New("the file holds no rules")
	}
	seen := map[string]bool{}
	for _, r := range all {
		switch {
		case !ruleID.MatchString(r.ID):
			return fmt.Errorf("rule id %q: use letters, digits, '-' or '_'", r.ID)
		case seen[r.ID]:
			return fmt.Errorf("rule %s is defined twice", r.ID)
		case model.SeverityRank(r.Severity) == 0:
			return fmt.Errorf("rule %s: severity %q is not CRITICAL, HIGH, MEDIUM or LOW", r.ID, r.Severity)
		case r.Title == "":
			return fmt.Errorf("rule %s: title is missing", r.ID)
		case r.Provider != "" && !slices.Contains(model.SourceKinds, r.Provider):
			return fmt.Errorf("rule %s: provider %q is not known", r.ID, r.Provider)
		}
		for framework, ids := range r.Controls {
			if !frameworkName.MatchString(framework) || len(ids) == 0 || slices.Contains(ids, "") {
				return fmt.Errorf("rule %s: controls of %q are not valid", r.ID, framework)
			}
		}
		seen[r.ID] = true
	}
	for _, r := range s.Static {
		if err := r.check(); err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	for _, r := range s.Posture {
		if err := r.check(); err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	for i := range s.Paths {
		if err := s.Paths[i].check(); err != nil {
			return fmt.Errorf("rule %s: %w", s.Paths[i].ID, err)
		}
	}
	for i := range s.Runtime {
		if err := s.Runtime[i].check(); err != nil {
			return fmt.Errorf("rule %s: %w", s.Runtime[i].ID, err)
		}
	}
	for _, r := range s.Activity {
		if err := r.check(); err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	for _, e := range s.Exceptions {
		if err := e.check(seen); err != nil {
			return fmt.Errorf("exception for %q: %w", e.Rule, err)
		}
	}
	return nil
}

func (r *StaticRule) check() error {
	c := r.Conditions
	set := 0
	for _, b := range []*bool{c.InternetExposed, c.IsRoot, c.Privileged, c.SensitiveMount, c.HasSecret} {
		if b == nil {
			continue
		}
		if !*b {
			return errors.New("a condition can only be true; remove it to ignore it")
		}
		set++
	}
	if c.MinCVESeverity != "" {
		if model.SeverityRank(c.MinCVESeverity) == 0 {
			return fmt.Errorf("min_cve_severity %q is not a severity", c.MinCVESeverity)
		}
		set++
	}
	if set == 0 {
		return errors.New("there are no conditions")
	}
	return nil
}

func (r *PostureRule) check() error {
	switch {
	case !model.KnownNodeType(r.Resource):
		return fmt.Errorf("resource %q is not a node type", r.Resource)
	case len(r.Where) == 0:
		return errors.New("where is empty")
	case r.Category == "":
		return errors.New("category is missing")
	case r.Fix == "":
		return errors.New("fix is missing")
	}
	if err := checkConditions(r.Applies, false); err != nil {
		return fmt.Errorf("applies: %w", err)
	}
	return checkConditions(r.Where, false)
}

func (r *PathRule) check() error {
	if len(r.Path) < 2 {
		return errors.New("path needs two steps or more")
	}
	edges, subjects := 0, 0
	for i := range r.Path {
		s := &r.Path[i]
		at := fmt.Sprintf("step %d", i+1)
		if s.Has != nil {
			if i == 0 || s.Edge != nil || s.Node != nil || s.Where != nil || s.Hops != 0 || s.Subject {
				return fmt.Errorf("%s: has must stand alone, after the resource it is about", at)
			}
			if !model.KnownEdgeType(s.Has.Edge) {
				return fmt.Errorf("%s: edge type %q is not known", at, s.Has.Edge)
			}
			if err := checkConditions(s.Has.Where, true); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			continue
		}
		if len(s.Node) == 0 {
			return fmt.Errorf("%s: node is missing", at)
		}
		for _, t := range s.Node {
			if !model.KnownNodeType(t) {
				return fmt.Errorf("%s: node type %q is not known", at, t)
			}
		}
		for _, t := range s.Edge {
			if !model.KnownEdgeType(t) {
				return fmt.Errorf("%s: edge type %q is not known", at, t)
			}
		}
		if err := checkConditions(s.Where, true); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if s.Subject {
			subjects++
		}
		if i == 0 {
			if s.Edge != nil || s.Hops != 0 {
				return fmt.Errorf("%s: the start has no edge and no hops", at)
			}
			continue
		}
		if len(s.Edge) == 0 {
			return fmt.Errorf("%s: edge is missing", at)
		}
		if s.Hops < 0 || s.Hops > maxHops {
			return fmt.Errorf("%s: hops must be 1 to %d", at, maxHops)
		}
		s.Hops = max(s.Hops, 1)
		edges += s.Hops
	}
	switch {
	case subjects > 1:
		return errors.New("only one step can be the subject")
	case edges == 0:
		return errors.New("path never moves")
	case edges > MaxPathEdges:
		return fmt.Errorf("path can have %d edges, and the limit is %d", edges, MaxPathEdges)
	}
	return nil
}

func (r *RuntimeRule) check() error {
	r.Event = cmp.Or(r.Event, model.EventExec)
	for _, b := range slices.Concat(r.MatchBinaries, r.NotBinaries) {
		if b == "" || path.Base(b) != b {
			return fmt.Errorf("%q is not a program name", b)
		}
	}
	for _, p := range r.MatchPaths {
		inner := strings.Split(strings.TrimSuffix(p, "*"), "/")
		if !cleanPath(p) || slices.ContainsFunc(inner, func(s string) bool { return s != "*" && strings.Contains(s, "*") }) {
			return fmt.Errorf("match_paths: %q is not an absolute path that may end in *, or have * for a whole directory name", p)
		}
	}
	for _, p := range r.MatchPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("match_ports: %d is not a port", p)
		}
	}
	r.prefixes = nil
	for _, a := range r.MatchAddresses {
		prefix, err := netip.ParsePrefix(a)
		if err != nil {
			return fmt.Errorf("match_addresses: %q is not a range such as 10.0.0.0/8", a)
		}
		r.prefixes = append(r.prefixes, prefix.Masked())
	}
	paths, connects := len(r.MatchPaths) > 0, len(r.MatchPorts)+len(r.MatchAddresses) > 0
	switch r.Event {
	case model.EventExec:
		if paths || connects {
			return errors.New("match_paths, match_ports and match_addresses are for other events")
		}
		if len(r.MatchBinaries) == 0 {
			return errors.New("match_binaries is empty")
		}
	case model.EventFile:
		if connects || !paths {
			return errors.New("a file rule needs match_paths, and no ports or addresses")
		}
	case model.EventConnect:
		if paths || !connects {
			return errors.New("a connect rule needs match_ports or match_addresses, and no paths")
		}
	default:
		return fmt.Errorf("event %q is not exec, connect or file", r.Event)
	}
	return nil
}

func (r *RuntimeRule) matches(e model.RuntimeEvent) bool {
	if cmp.Or(e.Kind, model.EventExec) != r.Event {
		return false
	}
	names := []string{e.Comm}
	if r.Event == model.EventExec {
		names = append(names, path.Base(e.Filename))
	}
	named := func(list []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(list, n) })
	}
	if len(r.MatchBinaries) > 0 && !named(r.MatchBinaries) || named(r.NotBinaries) {
		return false
	}
	if len(r.MatchPaths) > 0 && !slices.ContainsFunc(r.MatchPaths, func(p string) bool { return matchPath(p, e.Filename) }) {
		return false
	}
	if len(r.MatchPorts) > 0 && !slices.Contains(r.MatchPorts, int(e.Port)) {
		return false
	}
	if len(r.prefixes) > 0 {
		addr, err := netip.ParseAddr(e.Address)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		return slices.ContainsFunc(r.prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	return true
}

// matchPath compares an opened file with a rule. A * at the end stands for
// everything below, and one in the middle for one directory. A relative name is
// all the kernel gives for a file opened from its own directory, so only its
// last part can be compared.
func matchPath(pattern, file string) bool {
	if path.IsAbs(file) {
		file = path.Clean(file)
		for {
			before, after, wild := strings.Cut(pattern, "*")
			switch {
			case !wild:
				return file == pattern
			case !strings.HasPrefix(file, before):
				return false
			case after == "":
				return true
			}
			_, rest, ok := strings.Cut(file[len(before):], "/")
			if !ok {
				return false
			}
			pattern, file = after, "/"+rest
		}
	}
	last := path.Base(pattern)
	return !strings.Contains(last, "*") && path.Base(file) == last
}

// Match returns the runtime rules an event matches.
func (s *Set) Match(e model.RuntimeEvent) []RuntimeRule {
	var out []RuntimeRule
	for i := range s.Runtime {
		if s.Runtime[i].matches(e) {
			out = append(out, s.Runtime[i])
		}
	}
	return out
}

var activityFields = map[string]func(e *model.ActivityEvent) any{
	"actor":          func(e *model.ActivityEvent) any { return text(e.Actor) },
	"actor_kind":     func(e *model.ActivityEvent) any { return text(e.ActorKind) },
	"source_address": func(e *model.ActivityEvent) any { return text(e.SourceAddress) },
	"user_agent":     func(e *model.ActivityEvent) any { return text(e.UserAgent) },
	"target":         func(e *model.ActivityEvent) any { return text(e.Target) },
	"region":         func(e *model.ActivityEvent) any { return text(e.Region) },
	"succeeded":      func(e *model.ActivityEvent) any { return flag(e.Succeeded) },
	"mfa":            func(e *model.ActivityEvent) any { return flag(e.MFA) },
	"root":           func(e *model.ActivityEvent) any { return flag(e.Root) },
	"anonymous":      func(e *model.ActivityEvent) any { return flag(e.Anonymous) },
}

func text(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func flag(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func (r *ActivityRule) check() error {
	if r.Provider == "" {
		return errors.New("provider is missing")
	}
	if len(r.Actions) == 0 || slices.Contains(r.Actions, "") {
		return errors.New("actions is empty")
	}
	if (r.Count > 0) != (r.WithinMinutes > 0) || r.Count < 0 || r.WithinMinutes < 0 {
		return errors.New("count and within_minutes go together")
	}
	for _, c := range r.Where {
		if activityFields[c.Field] == nil {
			return fmt.Errorf("field %q is not known", c.Field)
		}
		isFlag := slices.Contains([]string{"succeeded", "mfa", "root", "anonymous"}, c.Field)
		set := 0
		for _, v := range []any{c.Is, c.Not} {
			if v == nil {
				continue
			}
			set++
			_, isBool := v.(bool)
			_, isText := v.(string)
			if isBool != isFlag || !isBool && !isText {
				return fmt.Errorf("field %s is compared with a value of another kind", c.Field)
			}
		}
		if c.Matches != nil {
			set++
			if isFlag || len(c.Matches) == 0 {
				return fmt.Errorf("field %s: matches needs patterns and a text field", c.Field)
			}
		}
		if set != 1 {
			return fmt.Errorf("field %s needs one comparison", c.Field)
		}
	}
	return nil
}

// Matches reports whether an event is what the rule describes. What the log did
// not say matches nothing. Count is for the caller to apply.
func (r *ActivityRule) Matches(e *model.ActivityEvent) bool {
	if e.Provider != r.Provider || !matchAny(r.Actions, e.Action) {
		return false
	}
	for _, c := range r.Where {
		v := activityFields[c.Field](e)
		if v == nil {
			return false
		}
		switch {
		case c.Is != nil && !equal(v, c.Is), c.Not != nil && equal(v, c.Not):
			return false
		case c.Matches != nil:
			if s, _ := v.(string); !matchAny(c.Matches, s) {
				return false
			}
		}
	}
	return true
}

func (e *Exception) check(rules map[string]bool) error {
	if !rules[e.Rule] {
		return errors.New("there is no such rule")
	}
	if e.Resource == "" || strings.TrimSpace(e.Reason) == "" {
		return errors.New("a resource and a reason are needed")
	}
	if e.Until != "" {
		if _, err := time.Parse(time.DateOnly, e.Until); err != nil {
			return fmt.Errorf("until %q is not a date such as 2027-06-30", e.Until)
		}
	}
	return nil
}

// Expired reports whether the exception's last day has passed.
func (e *Exception) Expired(now time.Time) bool {
	if e.Until == "" {
		return false
	}
	day, err := time.Parse(time.DateOnly, e.Until)
	return err != nil || !now.Before(day.AddDate(0, 0, 1))
}

// Covers reports whether the exception is about this finding.
func (e *Exception) Covers(rule, resource string) bool {
	return e.Rule == rule && Glob(e.Resource, resource)
}
