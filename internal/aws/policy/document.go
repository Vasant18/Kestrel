package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Limits on one document. AWS itself allows far less: 32 KiB for a key policy
// and 20 KiB for a bucket policy.
const (
	maxDocument   = 512 << 10
	maxStatements = 1000
	maxValues     = 4000
	maxConditions = 200
	maxValue      = 4096
)

// Document is one parsed policy. The zero value grants and denies nothing.
type Document struct {
	statements []statement
}

type statement struct {
	allow        bool
	actions      []string // lower case
	notAction    bool
	resources    []string // none: the statement names no resource
	notResource  bool
	principals   principals
	notPrincipal bool
	conditions   []condition // all have to hold
}

type principals struct {
	any       bool // "*"
	aws       []string
	service   []string
	federated []string
}

type condition struct {
	operator string // lower case, without set operator and IfExists
	ifExists bool
	set      string // "", "forallvalues" or "foranyvalue"
	key      string // lower case
	name     string // the key as written
	values   []string
}

// Parse reads a policy given as JSON or as URL-encoded JSON. What can not be
// read is an error, never a policy that does nothing.
func Parse(text string) (Document, error) {
	if len(text) > maxDocument {
		return Document{}, errors.New("policy: document is too large")
	}
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "{") {
		// PathUnescape leaves "+" as it is, which IAM's encoding needs.
		decoded, err := url.PathUnescape(text)
		if err != nil {
			return Document{}, errors.New("policy: document is neither JSON nor URL-encoded JSON")
		}
		text = strings.TrimSpace(decoded)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &top); err != nil || top == nil {
		return Document{}, errors.New("policy: document is not a JSON object")
	}
	for name := range top {
		if name != "Version" && name != "Id" && name != "Statement" {
			return Document{}, errors.New("policy: document has an unknown element")
		}
	}
	raw, ok := top["Statement"]
	if !ok {
		return Document{}, errors.New("policy: document has no Statement")
	}
	var list []map[string]json.RawMessage
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(raw, &one); err != nil {
			return Document{}, errors.New("policy: Statement can not be read")
		}
		list = append(list, one)
	} else if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return Document{}, errors.New("policy: Statement is not a statement or a list of them")
	}
	if len(list) > maxStatements {
		return Document{}, errors.New("policy: too many statements")
	}
	var d Document
	for i, fields := range list {
		s, err := parseStatement(fields)
		if err != nil {
			return Document{}, fmt.Errorf("policy: statement %d: %w", i+1, err)
		}
		d.statements = append(d.statements, s)
	}
	return d, nil
}

func parseStatement(fields map[string]json.RawMessage) (statement, error) {
	var s statement
	for name := range fields {
		switch name {
		case "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Principal", "NotPrincipal", "Condition":
		default:
			return s, errors.New("unknown element")
		}
	}
	var effect string
	if json.Unmarshal(fields["Effect"], &effect) != nil || effect != "Allow" && effect != "Deny" {
		return s, errors.New("Effect is not Allow or Deny")
	}
	s.allow = effect == "Allow"

	actions, not, found, err := either(fields, "Action", "NotAction")
	if err != nil {
		return s, err
	}
	if !found {
		return s, errors.New("no Action")
	}
	for _, a := range actions {
		s.actions = append(s.actions, strings.ToLower(a))
	}
	s.notAction = not

	s.resources, s.notResource, found, err = either(fields, "Resource", "NotResource")
	if err != nil {
		return s, err
	}
	if found && len(s.resources) == 0 {
		return s, errors.New("Resource is empty")
	}

	p, hasP := fields["Principal"]
	np, hasNP := fields["NotPrincipal"]
	switch {
	case hasP && hasNP:
		return s, errors.New("both Principal and NotPrincipal")
	case hasNP:
		p, s.notPrincipal = np, true
	}
	if hasP || hasNP {
		if s.principals, err = parsePrincipals(p); err != nil {
			return s, err
		}
	}
	if c, ok := fields["Condition"]; ok {
		if s.conditions, err = parseConditions(c); err != nil {
			return s, err
		}
	}
	return s, nil
}

// either reads an element or its Not form.
func either(fields map[string]json.RawMessage, name, notName string) (values []string, not, found bool, err error) {
	a, hasA := fields[name]
	b, hasB := fields[notName]
	switch {
	case hasA && hasB:
		return nil, false, false, fmt.Errorf("both %s and %s", name, notName)
	case hasB:
		a, not = b, true
	case !hasA:
		return nil, false, false, nil
	}
	values, err = stringList(a)
	return values, not, true, err
}

// stringList reads one string or a list of them.
func stringList(raw json.RawMessage) ([]string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, errors.New("value can not be read")
	}
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	if len(list) > maxValues {
		return nil, errors.New("too many values")
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		var s string
		switch t := e.(type) {
		case string:
			s = t
		case bool:
			s = fmt.Sprint(t)
		case float64:
			s = fmt.Sprint(t)
		default:
			return nil, errors.New("value is not a string")
		}
		if len(s) > maxValue {
			return nil, errors.New("value is too long")
		}
		out = append(out, s)
	}
	return out, nil
}

func parsePrincipals(raw json.RawMessage) (principals, error) {
	var p principals
	var all string
	if json.Unmarshal(raw, &all) == nil {
		if all != "*" {
			return p, errors.New("Principal is a string other than *")
		}
		p.any = true
		return p, nil
	}
	var kinds map[string]json.RawMessage
	if err := json.Unmarshal(raw, &kinds); err != nil || len(kinds) == 0 {
		return p, errors.New("Principal can not be read")
	}
	for kind, value := range kinds {
		list, err := stringList(value)
		if err != nil {
			return p, err
		}
		switch kind {
		case "AWS":
			if slices.Contains(list, "*") {
				p.any = true
			}
			p.aws = list
		case "Service":
			p.service = list
		case "Federated":
			p.federated = list
		case "CanonicalUser": // an S3 account id with no account number to match
		default:
			return p, errors.New("unknown kind of principal")
		}
	}
	return p, nil
}

func parseConditions(raw json.RawMessage) ([]condition, error) {
	var block map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &block); err != nil {
		return nil, errors.New("Condition can not be read")
	}
	var out []condition
	for operator, keys := range block {
		if keys == nil {
			return nil, errors.New("Condition has an operator with no key")
		}
		c := condition{operator: strings.ToLower(operator)}
		if set, rest, ok := strings.Cut(c.operator, ":"); ok {
			c.set, c.operator = set, rest
		}
		c.operator, c.ifExists = strings.CutSuffix(c.operator, "ifexists")
		for name, value := range keys {
			values, err := stringList(value)
			if err != nil {
				return nil, err
			}
			if len(name) > maxValue || len(out) >= maxConditions {
				return nil, errors.New("Condition is too large")
			}
			c.name, c.key, c.values = name, strings.ToLower(name), values
			out = append(out, c)
		}
	}
	// The block is a map: put it in one order.
	slices.SortFunc(out, func(a, b condition) int {
		return cmp.Or(strings.Compare(a.key, b.key), strings.Compare(a.set, b.set), strings.Compare(a.operator, b.operator),
			strings.Compare(fmt.Sprint(a.ifExists), fmt.Sprint(b.ifExists)), strings.Compare(a.name, b.name))
	})
	return out, nil
}
