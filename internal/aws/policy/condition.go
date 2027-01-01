package policy

import (
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// An answer is yes, no, or maybe when it hangs on something that was not read.
type answer int

const (
	no answer = iota
	maybe
	yes
)

// actor is who sends a request.
type actor struct {
	arn       string // "" for anyone, and for "some principal of an account"
	account   string
	kind      string // one of the model.Identity values
	anonymous bool
}

type request struct {
	who             actor
	action          string // lower case
	resource        string
	resourceAccount string
	extra           map[string]string // values the service sets, like kms:viaservice
}

type keyState int

const (
	unknown keyState = iota // the request may or may not have it
	present
	absent
)

// lookup gives the value a condition key has in the request.
func (r *request) lookup(key string) (string, keyState) {
	if v, ok := r.extra[key]; ok {
		return v, present
	}
	switch key {
	case "aws:principalaccount", "kms:calleraccount":
		if r.who.anonymous {
			return "anonymous", present
		}
		return r.who.account, present
	case "aws:principalarn":
		switch {
		case r.who.anonymous:
			return "", absent
		case r.who.arn != "":
			return r.who.arn, present
		}
	case "aws:principaltype":
		switch {
		case r.who.anonymous:
			return "Anonymous", present
		case r.who.kind == model.IdentityUser:
			return "User", present
		case r.who.kind == model.IdentityRole:
			return "AssumedRole", present
		}
	case "aws:username":
		switch {
		case r.who.kind == model.IdentityUser:
			return r.who.arn[strings.LastIndexByte(r.who.arn, '/')+1:], present
		case r.who.anonymous || r.who.kind == model.IdentityRole:
			return "", absent
		}
	case "aws:resourceaccount":
		return r.resourceAccount, present
	case "aws:securetransport":
		// Whoever sends the request chooses TLS.
		return "true", present
	case "aws:sourceaccount", "aws:sourcearn", "aws:sourceowner":
		// Set only when a service calls for a resource, not by an identity.
		return "", absent
	case urlAuthKey, urlCallKey:
		// Only a call through a function's web address has these.
		return "", absent
	case "aws:principalorgid":
		if r.who.anonymous {
			return "", absent
		}
	}
	return "", unknown
}

var negated = map[string]string{
	"stringnotequals": "stringequals", "stringnotequalsignorecase": "stringequalsignorecase",
	"stringnotlike": "stringlike", "arnnotequals": "arnequals", "arnnotlike": "arnlike",
}

// compare reports whether a present value matches one listed value.
func compare(operator, listed, value string) (matched, understood bool) {
	if strings.Contains(listed, "${") {
		return false, false
	}
	switch operator {
	case "stringequals":
		return listed == value, true
	case "stringequalsignorecase", "bool":
		return strings.EqualFold(listed, value), true
	case "stringlike":
		return glob(listed, value), true
	case "arnequals", "arnlike":
		return matchARN(listed, value), true
	}
	return false, false
}

func (c *condition) judge(r *request) answer {
	value, state := r.lookup(c.key)
	if c.operator == "null" {
		if state == unknown || len(c.values) != 1 {
			return maybe
		}
		if strings.EqualFold(c.values[0], "true") == (state == absent) {
			return yes
		}
		return no
	}
	operator, not := c.operator, false
	if base, ok := negated[operator]; ok {
		operator, not = base, true
	}
	// An address range that holds every address asks for nothing.
	if operator == "ipaddress" && c.key == "aws:sourceip" && slices.Contains(c.values, "0.0.0.0/0") {
		return yes
	}
	switch state {
	case unknown:
		return maybe
	case absent:
		switch {
		case c.ifExists || c.set == "forallvalues":
			return yes
		case c.set == "foranyvalue":
			return no
		case not:
			return yes
		}
		if _, understood := compare(operator, "", ""); !understood {
			return maybe
		}
		return no
	}
	matched, unsure := false, false
	for _, listed := range c.values {
		m, understood := compare(operator, listed, value)
		matched = matched || m
		unsure = unsure || !understood
	}
	switch {
	case matched && not:
		return no
	case matched:
		return yes
	case unsure:
		return maybe
	case not:
		return yes
	}
	return no
}

// holds judges every condition of a statement. keys names what was not known.
func (s *statement) holds(r *request) (result answer, keys []string) {
	result = yes
	for i := range s.conditions {
		c := &s.conditions[i]
		switch c.judge(r) {
		case no:
			return no, nil
		case maybe:
			result = maybe
			keys = append(keys, model.Short(c.name, 80))
		}
	}
	return result, keys
}
