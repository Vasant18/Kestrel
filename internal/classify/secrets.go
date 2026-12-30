// Package classify recognises secrets and personal data in a name or a sample.
// It returns what kind was found, never the value.
package classify

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var secretName = regexp.MustCompile(`(?i)(secret|passw(or)?d|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|(^|_)(pass|pwd)($|_))`)

// A name ending like this holds the credential itself, so a number or a slash
// in the value does not make it a setting.
var credentialName = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret([_-]?access)?([_-]?key)?|(^|_)(pass|pwd))$`)

// Names of settings that hold where a secret is, not the secret.
var referenceSuffixes = []string{"_FILE", "_PATH", "_ARN", "_SECRET_NAME"}

// A Vault AppRole secret id is a credential; elsewhere a secret id is a name.
var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var secretValue = []*regexp.Regexp{
	accessKeyID,
	regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`),
	regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`(?i)\bAccountKey=[A-Za-z0-9+/]{40,}`),
}

// An AWS access key id is public; the secret is the other half.
var accessKeyID = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)

// Variable is a variable that looks like a credential.
type Variable struct {
	Name  string
	KeyID string // the public id of the cloud access key it holds, or ""
}

// Variables returns the "NAME=value" entries that look like credentials, by name.
func Variables(env []string) []Variable {
	// A repeated variable takes its last value.
	values := map[string]string{}
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if ok && name != "" {
			values[name] = value
		}
	}
	var out []Variable
	for name, value := range values {
		if IsSecret(name, value) {
			out = append(out, Variable{Name: name, KeyID: KeyID(value)})
		}
	}
	slices.SortFunc(out, func(a, b Variable) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// KeyID returns the first AWS access key id in a text, or "".
func KeyID(text string) string { return accessKeyID.FindString(text) }

func IsSecret(name, value string) bool {
	for _, re := range secretValue {
		if re.MatchString(value) {
			return true
		}
	}
	upper := strings.ToUpper(name)
	if upper == "PWD" || slices.ContainsFunc(referenceSuffixes, func(s string) bool { return strings.HasSuffix(upper, s) }) {
		return false
	}
	if strings.HasSuffix(upper, "_SECRET_ID") {
		return uuid.MatchString(value)
	}
	if credentialName.MatchString(name) {
		return !switchValue(value)
	}
	return secretName.MatchString(name) && !plainValue(value)
}

// switchValue reports the values that cannot be a credential even under a
// credential's name: a switch, or where Docker puts a secret file.
func switchValue(v string) bool {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "0", "1", "true", "false", "yes", "no", "on", "off":
		return true
	}
	return strings.HasPrefix(v, "/run/secrets/")
}

// plainValue reports values that are settings rather than credentials.
func plainValue(v string) bool {
	if switchValue(v) {
		return true
	}
	v = strings.TrimSpace(v)
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return true
	}
	if _, err := time.ParseDuration(v); err == nil {
		return true
	}
	for _, prefix := range []string{"/", "./", "../", "~/", "arn:"} {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return false
}
