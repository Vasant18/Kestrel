package policy

import "strings"

// Who a condition limits a statement to, when it names everyone as principal.
var limitingKeys = map[string]bool{
	"aws:sourceaccount": true, "aws:sourcearn": true, "aws:sourceowner": true,
	"aws:principalaccount": true, "aws:principalarn": true, "kms:calleraccount": true,
	"aws:principalorgid": true, "aws:principalorgpaths": true, "aws:sourceorgid": true, "aws:sourceorgpaths": true,
	"aws:sourcevpc": true, "aws:sourcevpce": true, "aws:sourceip": true, "aws:sourcevpcarn": true,
	"aws:userid": true,
}

// Conditions any stranger can meet, among them names and tags that are the
// stranger's own to choose.
var openKeys = map[string]bool{
	"aws:securetransport": true, "aws:referer": true, "aws:useragent": true, "aws:currenttime": true,
	"aws:epochtime": true, "s3:prefix": true, "s3:delimiter": true, "s3:max-keys": true, "s3:x-amz-acl": true,
	"aws:username": true, "aws:principaltype": true, "aws:vpcsourceip": true, "aws:requestedregion": true,
	"sts:rolesessionname": true, "sts:sourceidentity": true, "aws:sourceidentity": true,
}

func open(key string) bool {
	return openKeys[key] || strings.HasPrefix(key, "aws:principaltag/") || strings.HasPrefix(key, "aws:requesttag/")
}

// reach is who a statement open to every principal still lets in.
type reach struct {
	everyone bool
	unsure   bool     // a condition that may or may not keep strangers out
	accounts []string // limited to these accounts
	limited  bool     // limited in a way that names no account, like a network or an organisation
	org      bool     // limited to an organisation, whose accounts were not all read
}

// limit works out who a statement for "*" reaches.
func (s *statement) limit() reach {
	var out reach
	limited := false
	for i := range s.conditions {
		c := &s.conditions[i]
		if !limitingKeys[c.key] {
			// Kestrel can not say whether a stranger meets any other condition.
			out.unsure = out.unsure || !open(c.key)
			continue
		}
		// Only a condition that names what it lets in, and fails without the key,
		// keeps strangers out.
		// "Not" operators let in all but what they name.
		if strings.Contains(c.operator, "not") || c.ifExists || c.set == "forallvalues" || c.operator == "null" {
			continue
		}
		accounts, fixed := c.fixedAccounts()
		if !fixed {
			continue
		}
		limited = true
		switch {
		case accounts != nil:
			out.accounts = append(out.accounts, accounts...)
		case strings.Contains(c.key, "org"):
			out.org = true
		default:
			out.limited = true
		}
	}
	out.everyone = !limited && !out.unsure
	out.unsure = out.unsure && !limited
	return out
}

// fixedAccounts reports whether the values of a condition keep strangers out,
// and the accounts they name when each of them names one. A value that a
// stranger can have, by choosing a name or through a wildcard, does not.
func (c *condition) fixedAccounts() (accounts []string, fixed bool) {
	if len(c.values) == 0 {
		return nil, false
	}
	all := true
	for _, v := range c.values {
		account, narrow := narrows(c.key, v)
		switch {
		case !narrow:
			return nil, false
		case account == "":
			all = false
		default:
			accounts = append(accounts, account)
		}
	}
	if !all {
		return nil, true
	}
	return accounts, true
}

// narrows says whether one value of a key keeps strangers out, and which account
// it lets in when it names one.
func narrows(key, v string) (account string, ok bool) {
	exact := v != "" && !strings.ContainsAny(v, "*?") && !strings.Contains(v, "${")
	switch key {
	case "aws:sourceaccount", "aws:sourceowner", "aws:principalaccount", "kms:calleraccount":
		return v, isAccount(v)
	case "aws:sourcearn", "aws:principalarn", "aws:sourcevpcarn":
		parts := strings.SplitN(v, ":", 6)
		if len(parts) != 6 {
			return "", false
		}
		if isAccount(parts[4]) {
			return parts[4], true
		}
		// A bucket ARN has no account. Its name is one bucket only when all of it
		// is written out.
		name, _, _ := strings.Cut(parts[5], "/")
		return "", parts[4] == "" && parts[2] == "s3" && name != "" && !strings.ContainsAny(name, "*?$")
	case "aws:sourceip":
		if _, bits, cut := strings.Cut(v, "/"); cut && len(bits) < 2 && bits < "8" {
			return "", false // most of the internet
		}
		return "", true
	case "aws:userid":
		// The unique id in front is AWS's; the session name behind it is not.
		id, _, _ := strings.Cut(v, ":")
		if isAccount(id) {
			return id, true
		}
		return "", (strings.HasPrefix(id, "AROA") || strings.HasPrefix(id, "AIDA")) && !strings.ContainsAny(id, "*?$")
	case "aws:principalorgid", "aws:sourceorgid":
		return "", exact && strings.HasPrefix(v, "o-")
	case "aws:principalorgpaths", "aws:sourceorgpaths":
		organisation, _, cut := strings.Cut(v, "/")
		return "", cut && strings.HasPrefix(organisation, "o-") && !strings.ContainsAny(organisation, "*?$")
	}
	return "", exact // a network: a part of an id names many
}

func isAccount(s string) bool {
	return len(s) == 12 && strings.Trim(s, "0123456789") == ""
}
