package rules

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Truth is the answer to a condition. Unknown is what an absent property gives.
// The order makes "and" the smaller and "or" the larger of two answers.
type Truth int8

const (
	No Truth = iota
	Unknown
	Yes
)

func truth(b bool) Truth {
	if b {
		return Yes
	}
	return No
}

// Condition asks one thing of one property, or, with Any, whether one of
// several conditions holds.
type Condition struct {
	Property      string      `yaml:"property"`
	Is            any         `yaml:"is"`
	Not           any         `yaml:"not"`
	In            []any       `yaml:"in"`
	Matches       []string    `yaml:"matches"` // patterns with * and ?
	Contains      string      `yaml:"contains"`
	Reaches       []int       `yaml:"reaches"`  // ports
	Protocol      string      `yaml:"protocol"` // of the ports reaches asks about; any when empty
	AtLeast       any         `yaml:"at_least"`
	Below         any         `yaml:"below"`
	OlderThanDays *int        `yaml:"older_than_days"`
	Known         *bool       `yaml:"known"`
	Any           []Condition `yaml:"any"`
}

// Lookup returns the value of a property, or nil when it is absent.
type Lookup func(property string) any

// Properties looks things up in the first map that has them.
func Properties(maps ...map[string]any) Lookup {
	return func(name string) any {
		for _, m := range maps {
			if v, ok := m[name]; ok {
				return v
			}
		}
		return nil
	}
}

// All judges conditions that must all hold. missing names the first property
// whose absence made the answer Unknown.
func All(conditions []Condition, get Lookup, now time.Time) (answer Truth, missing string) {
	answer = Yes
	for i := range conditions {
		t, m := conditions[i].judge(get, now)
		if t == No {
			return No, ""
		}
		if t < answer {
			answer, missing = t, m
		}
	}
	return answer, missing
}

func (c *Condition) judge(get Lookup, now time.Time) (Truth, string) {
	if len(c.Any) > 0 {
		answer, missing := No, ""
		for i := range c.Any {
			t, m := c.Any[i].judge(get, now)
			if t == Yes {
				return Yes, ""
			}
			if t > answer {
				answer, missing = t, m
			}
		}
		return answer, missing
	}
	v := get(c.Property)
	if c.Known != nil {
		return truth((v != nil) == *c.Known), ""
	}
	if v == nil {
		return Unknown, c.Property
	}
	t := c.compare(v, now)
	if t == Unknown {
		return Unknown, c.Property
	}
	return t, ""
}

func (c *Condition) compare(v any, now time.Time) Truth {
	one := map[string]any{c.Property: v}
	switch {
	case c.Is != nil:
		return truth(equal(v, c.Is))
	case c.Not != nil:
		return truth(!equal(v, c.Not))
	case c.In != nil:
		return truth(slices.ContainsFunc(c.In, func(w any) bool { return equal(v, w) }))
	case c.Matches != nil:
		values := model.Strings(one, c.Property)
		if s, ok := v.(string); ok {
			values = []string{s}
		}
		return truth(slices.ContainsFunc(values, func(s string) bool { return matchAny(c.Matches, s) }))
	case c.Contains != "":
		return truth(slices.Contains(model.Strings(one, c.Property), c.Contains))
	case c.Reaches != nil:
		return truth(reaches(model.Strings(one, c.Property), c.Reaches, c.Protocol))
	case c.AtLeast != nil:
		return compareOrder(v, c.AtLeast, func(a, b float64) bool { return a >= b })
	case c.Below != nil:
		return compareOrder(v, c.Below, func(a, b float64) bool { return a < b })
	case c.OlderThanDays != nil:
		t, ok := model.Time(one, c.Property)
		if !ok {
			return Unknown
		}
		return truth(now.Sub(t) > time.Duration(*c.OlderThanDays)*24*time.Hour)
	}
	return Unknown
}

func equal(a, b any) bool {
	if x, ok := asNumber(a); ok {
		y, ok := asNumber(b)
		return ok && x == y
	}
	switch a := a.(type) {
	case bool:
		b, ok := b.(bool)
		return ok && a == b
	case string:
		b, ok := b.(string)
		return ok && a == b
	}
	return false
}

func asNumber(v any) (float64, bool) {
	return model.Number(map[string]any{"": v}, "")
}

// compareOrder orders numbers, and severities by how bad they are. A severity
// Trivy could not give is not known, so it is not below anything.
func compareOrder(v, limit any, ok func(a, b float64) bool) Truth {
	if s, isText := v.(string); isText {
		text, _ := limit.(string)
		rank := model.SeverityRank(s)
		if rank == 0 {
			return Unknown
		}
		return truth(ok(float64(rank), float64(model.SeverityRank(text))))
	}
	a, okA := asNumber(v)
	b, okB := asNumber(limit)
	if !okA || !okB {
		return Unknown
	}
	return truth(ok(a, b))
}

// Reaches reports whether an open port entry covers one of the ports. An entry
// that can not be read counts as covering it.
func Reaches(open []string, ports []int) bool { return reaches(open, ports, "") }

func reaches(open []string, ports []int, protocol string) bool {
	ranges := make([]PortRange, len(ports))
	for i, p := range ports {
		ranges[i] = PortRange{From: p, To: p, Protocol: protocol}
	}
	return ReachesRange(open, ranges)
}

// PortRange is a run of ports, both ends included, over one protocol or, when
// that is empty, any.
type PortRange struct {
	From, To int
	Protocol string
}

// ReachesRange is Reaches for runs of ports.
func ReachesRange(open []string, ports []PortRange) bool {
	for _, entry := range open {
		if entry == "all" {
			return true
		}
		protocol, numbers, ok := strings.Cut(entry, "/")
		if !ok {
			return true
		}
		if protocol == "icmp" || protocol == "icmpv6" {
			continue
		}
		low, high, isRange := strings.Cut(numbers, "-")
		if !isRange {
			high = low
		}
		from, err1 := strconv.Atoi(low)
		to, err2 := strconv.Atoi(high)
		if err1 != nil || err2 != nil {
			return true
		}
		for _, p := range ports {
			if from <= p.To && p.From <= to && (p.Protocol == "" || strings.EqualFold(protocol, p.Protocol)) {
				return true
			}
		}
	}
	return false
}

func matchAny(patterns []string, s string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return Glob(p, s) })
}

// Glob matches * to any run of characters, slashes included, and ? to one.
func Glob(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// operators returns the names of those that are set.
func (c *Condition) operators() []string {
	var out []string
	add := func(on bool, name string) {
		if on {
			out = append(out, name)
		}
	}
	add(c.Is != nil, "is")
	add(c.Not != nil, "not")
	add(c.In != nil, "in")
	add(c.Matches != nil, "matches")
	add(c.Contains != "", "contains")
	add(c.Reaches != nil, "reaches")
	add(c.AtLeast != nil, "at_least")
	add(c.Below != nil, "below")
	add(c.OlderThanDays != nil, "older_than_days")
	add(c.Known != nil, "known")
	return out
}

func checkConditions(conditions []Condition, allowKnown bool) error {
	for i := range conditions {
		if err := conditions[i].check(allowKnown); err != nil {
			return err
		}
	}
	return nil
}

func (c *Condition) check(allowKnown bool) error {
	ops := c.operators()
	switch {
	case c.Protocol != "" && c.Reaches == nil:
		return errors.New("protocol goes with reaches")
	case c.Protocol != "" && c.Protocol != "tcp" && c.Protocol != "udp":
		return errors.New("protocol is tcp or udp")
	}
	if c.Any != nil {
		if c.Property != "" || len(ops) > 0 {
			return errors.New("a condition with any can hold nothing else")
		}
		if len(c.Any) < 2 {
			return errors.New("any needs two conditions or more")
		}
		return checkConditions(c.Any, allowKnown)
	}
	kind, ok := model.PropertyKind(c.Property)
	if !ok {
		return fmt.Errorf("property %q is not known", c.Property)
	}
	if len(ops) != 1 {
		return fmt.Errorf("property %s needs one comparison, and has %d", c.Property, len(ops))
	}
	bad := func(why string) error { return fmt.Errorf("property %s: %s: %s", c.Property, ops[0], why) }
	fits := func(v any) bool {
		return model.CheckProperties(map[string]any{c.Property: v}) == nil && kind != model.KindList && kind != model.KindTime
	}
	switch ops[0] {
	case "is", "not":
		v := c.Is
		if v == nil {
			v = c.Not
		}
		if !fits(v) {
			return bad(fmt.Sprintf("does not fit a %s", kind))
		}
	case "in":
		if len(c.In) == 0 {
			return bad("is empty")
		}
		for _, v := range c.In {
			if !fits(v) {
				return bad(fmt.Sprintf("does not fit a %s", kind))
			}
		}
	case "matches":
		if len(c.Matches) == 0 || slices.Contains(c.Matches, "") {
			return bad("is empty")
		}
		if kind != model.KindString && kind != model.KindList {
			return bad("needs a string or a list")
		}
	case "contains":
		if kind != model.KindList {
			return bad("needs a list")
		}
	case "reaches":
		if kind != model.KindList || len(c.Reaches) == 0 {
			return bad("needs a list of ports")
		}
		for _, p := range c.Reaches {
			if p < 1 || p > 65535 {
				return bad(fmt.Sprintf("%d is not a port", p))
			}
		}
	case "at_least", "below":
		v := c.AtLeast
		if v == nil {
			v = c.Below
		}
		_, number := asNumber(v)
		text, _ := v.(string)
		severity := c.Property == model.PropSeverity && model.SeverityRank(text) > 0
		if !severity && !(kind == model.KindNumber && number) {
			return bad("needs a number, or a severity for the property severity")
		}
	case "older_than_days":
		if kind != model.KindTime || *c.OlderThanDays < 0 {
			return bad("needs a time and a number of days")
		}
	case "known":
		if !allowKnown {
			return bad("a posture rule can not ask whether something is known; what is not known is reported as not judged")
		}
	}
	return nil
}

// cleanPath reports whether a pattern names an absolute path without "..".
func cleanPath(p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p
}

// PropertiesOf lists the properties the conditions ask about, each once.
func PropertiesOf(conditions []Condition) []string {
	var out []string
	for _, c := range conditions {
		found := []string{c.Property}
		if len(c.Any) > 0 {
			found = PropertiesOf(c.Any)
		}
		for _, p := range found {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}
