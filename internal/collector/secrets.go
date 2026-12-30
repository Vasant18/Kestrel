package collector

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxEnvName = 256

var secretName = regexp.MustCompile(`(?i)(secret|passw(or)?d|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|(^|_)(pass|pwd)($|_))`)

// A name ending like this holds the credential itself, so a number or a slash
// in the value does not make it a setting.
var credentialName = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret([_-]?access)?([_-]?key)?|(^|_)(pass|pwd))$`)

var secretValue = []*regexp.Regexp{
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`),
	regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`),
}

// secretNames returns the names of the variables that look like credentials.
// Nothing about their values leaves this function.
func secretNames(env []string) []string {
	// A repeated variable takes its last value.
	values := map[string]string{}
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if ok && name != "" {
			values[name] = value
		}
	}
	var out []string
	for name, value := range values {
		if isSecret(name, value) {
			out = append(out, short(name, maxEnvName))
		}
	}
	slices.Sort(out)
	return out
}

func isSecret(name, value string) bool {
	for _, re := range secretValue {
		if re.MatchString(value) {
			return true
		}
	}
	upper := strings.ToUpper(name)
	if upper == "PWD" || strings.HasSuffix(upper, "_FILE") || strings.HasSuffix(upper, "_PATH") {
		return false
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
	for _, prefix := range []string{"/", "./", "../", "~/"} {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return false
}
