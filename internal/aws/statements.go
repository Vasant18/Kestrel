package aws

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// maxDocument bounds a policy that is read here. AWS allows far less.
const maxDocument = 256 << 10

type rawStatement struct {
	Effect       string
	Principal    json.RawMessage
	NotPrincipal json.RawMessage
	Action       json.RawMessage
	NotAction    json.RawMessage
	Resource     json.RawMessage
	NotResource  json.RawMessage
	Condition    map[string]map[string]json.RawMessage
}

// statements reads the statements of a policy that may still be URL encoded.
// AWS gives one statement as an object or several as an array.
func statements(text string) ([]rawStatement, bool) {
	if len(text) > maxDocument {
		return nil, false
	}
	if !strings.HasPrefix(strings.TrimSpace(text), "{") {
		decoded, err := url.PathUnescape(text)
		if err != nil {
			return nil, false
		}
		text = decoded
	}
	var d struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(text), &d) != nil {
		return nil, false
	}
	var many []rawStatement
	if json.Unmarshal(d.Statement, &many) == nil {
		return many, true
	}
	var one rawStatement
	if json.Unmarshal(d.Statement, &one) != nil {
		return nil, false
	}
	return []rawStatement{one}, true
}

// oneOrMany reads a string or a list of strings.
func oneOrMany(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

// principals returns the principals of one kind, such as "Federated". "*" alone
// stands for every principal.
func principals(raw json.RawMessage, kind string) (names []string, everyone bool) {
	var all string
	if json.Unmarshal(raw, &all) == nil {
		return nil, all == "*"
	}
	var by map[string]json.RawMessage
	if json.Unmarshal(raw, &by) != nil {
		return nil, false
	}
	return oneOrMany(by[kind]), slices.Contains(oneOrMany(by["AWS"]), "*")
}

func matchesAction(patterns, actions []string) bool {
	for _, p := range patterns {
		p = strings.ToLower(p)
		for _, a := range actions {
			a = strings.ToLower(a)
			if p == a || p == "*" {
				return true
			}
			if prefix, ok := strings.CutSuffix(p, "*"); ok && strings.HasPrefix(a, prefix) {
				return true
			}
		}
	}
	return false
}

// requiresTLS tells whether a policy refuses everyone who does not use TLS, for
// all of the actions on all of the resources that the probes stand for. Several
// statements may share the work. known is false when a statement that could do
// it is written with what it excepts, which is not worked out.
func requiresTLS(list []rawStatement, actions, probes []string) (required, known bool) {
	covered := map[string]bool{}
	excepting := false
	for _, st := range list {
		if st.Effect != "Deny" || !onlyWithoutTLS(st) {
			continue
		}
		if st.NotPrincipal != nil || st.NotAction != nil || st.NotResource != nil {
			excepting = true
			continue
		}
		if _, everyone := principals(st.Principal, "AWS"); !everyone {
			continue
		}
		// A statement of a resource's own policy may leave the resource out.
		if st.Resource != nil && !covers(oneOrMany(st.Resource), probes) {
			continue
		}
		for _, a := range actions {
			if matchesAction(oneOrMany(st.Action), []string{a}) {
				covered[a] = true
			}
		}
	}
	switch {
	case len(covered) == len(actions):
		return true, true
	case excepting:
		return false, false
	}
	return false, true
}

// onlyWithoutTLS tells whether a statement applies to requests without TLS. A
// second condition would let some of them through.
func onlyWithoutTLS(st rawStatement) bool {
	if len(st.Condition) != 1 {
		return false
	}
	keys := st.Condition["Bool"]
	if keys == nil {
		keys = st.Condition["BoolIfExists"]
	}
	if len(keys) != 1 {
		return false
	}
	for key, raw := range keys {
		var no bool
		values := oneOrMany(raw)
		if strings.EqualFold(key, "aws:SecureTransport") &&
			(len(values) == 1 && strings.EqualFold(values[0], "false") || json.Unmarshal(raw, &no) == nil && string(raw) == "false") {
			return true
		}
	}
	return false
}

// covers tells whether one of the patterns matches every probe.
func covers(patterns, probes []string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		return !slices.ContainsFunc(probes, func(probe string) bool { return !glob(pattern, probe) })
	})
}

// glob matches "*" to any run of characters and "?" to one.
func glob(pattern, value string) bool {
	p, v, star, mark := 0, 0, -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, v
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == value[v]):
			p++
			v++
		case star >= 0:
			mark++
			p, v = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}
