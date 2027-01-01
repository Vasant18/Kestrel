package policy

import "strings"

// glob matches a pattern with * (any run of characters) and ? (one character).
// It takes at most len(pattern)*len(value) steps.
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
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// matchARN matches a resource or ARN pattern. A wildcard stays inside its part
// of the ARN, except in the last part of the pattern, which takes the rest.
func matchARN(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	p := strings.SplitN(pattern, ":", 6)
	v := strings.SplitN(value, ":", 6)
	if len(v) < len(p) {
		return false
	}
	last := len(p) - 1
	for i := range last {
		if !glob(p[i], v[i]) {
			return false
		}
	}
	return glob(p[last], strings.Join(v[last:], ":"))
}

// matchAction matches action names, which have no case. Both sides are lower case.
func matchAction(patterns []string, action string) bool {
	for _, p := range patterns {
		if glob(p, action) {
			return true
		}
	}
	return false
}

func matchAnyARN(patterns []string, value string) bool {
	for _, p := range patterns {
		if matchARN(p, value) {
			return true
		}
	}
	return false
}

// probe stands for "any name" in a resource: no policy has it as a literal, so
// only a wildcard matches it.
const probe = "\x01\x01\x01\x01\x01\x01\x01\x01"

var wildcards = strings.NewReplacer("*", probe, "?", "\x01")

// instance makes one concrete name out of a pattern.
func instance(pattern string) string { return wildcards.Replace(pattern) }

// anyARN is a resource that only a pattern as wide as "*" or "arn:aws:*" matches.
func anyARN(partition string) string {
	return "arn:" + partition + ":" + probe + ":" + probe + ":" + probe + ":" + probe
}
