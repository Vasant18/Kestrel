package collector

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxIncludes = 64
	maxDepth    = 4
)

// sshdConfig is what the files of the SSH server say. A keyword keeps the first
// value it is given.
type sshdConfig struct {
	global map[string]string
	// matched holds every value given only for some users or addresses.
	matched map[string][]string
	inMatch bool
	files   int
}

var sshdKeywords = []string{
	"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
	"challengeresponseauthentication", "usepam", "authenticationmethods",
}

const sshSpace = " \t\r\n"

// sshdLine splits a line of the SSH server's settings the way OpenSSH does: the
// keyword ends at a space, a quote or "=", the rest is split into words that
// may be quoted, and "#" starts a comment only at the start of a word. A line
// with a quote that is not closed stops the server.
func sshdLine(line string) (keyword string, args []string, err error) {
	line = strings.TrimLeft(strings.TrimRight(line, sshSpace+"\f"), sshSpace)
	if line == "" || line[0] == '#' {
		return "", nil, nil
	}
	unclosed := errors.New("a quote is not closed")
	if line[0] == '"' {
		end := strings.IndexByte(line[1:], '"')
		if end < 0 {
			return "", nil, unclosed
		}
		keyword, line = line[1:end+1], line[end+2:]
	} else {
		end := strings.IndexAny(line, sshSpace+`="`)
		if end < 0 {
			return strings.ToLower(line), nil, nil
		}
		keyword, line = line[:end], line[end:]
	}
	line = strings.TrimLeft(line, sshSpace)
	if after, ok := strings.CutPrefix(line, "="); ok {
		line = strings.TrimLeft(after, sshSpace)
	}
	var word []byte
	quote, inside := byte(0), false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if !inside {
			if c == ' ' || c == '\t' {
				continue
			}
			if c == '#' {
				break
			}
			inside = true
		}
		switch {
		case c == '\\' && i+1 < len(line) && (strings.IndexByte(`'"\`, line[i+1]) >= 0 || quote == 0 && line[i+1] == ' '):
			i++
			word = append(word, line[i])
		case quote == 0 && (c == ' ' || c == '\t'):
			args, word, inside = append(args, string(word)), nil, false
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		default:
			word = append(word, c)
		}
	}
	if quote != 0 {
		return "", nil, unclosed
	}
	if inside {
		args = append(args, string(word))
	}
	return strings.ToLower(keyword), args, nil
}

func (h *hostFacts) sshdFile(c *sshdConfig, name string, depth int) error {
	c.files++
	if depth > maxDepth || c.files > maxIncludes {
		return errors.New("too many included files")
	}
	data, err := h.f.read(name, maxHostFile)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, args, err := sshdLine(line)
		if err != nil {
			return err
		}
		if len(args) == 0 {
			continue
		}
		value := strings.ToLower(args[0])
		if key == "authenticationmethods" {
			value = strings.ToLower(strings.Join(args, " "))
		}
		switch {
		case key == "match":
			c.inMatch = len(args) != 1 || value != "all"
		case key == "include":
			// A Match inside an included file ends with it.
			before := c.inMatch
			for _, pattern := range args {
				names, err := h.included(pattern)
				if err != nil {
					return err
				}
				for _, one := range names {
					if err := h.sshdFile(c, one, depth+1); err != nil {
						return err
					}
					c.inMatch = before
				}
			}
		case !slices.Contains(sshdKeywords, key):
		case c.inMatch:
			c.matched[key] = append(c.matched[key], value)
		default:
			if _, set := c.global[key]; !set {
				c.global[key] = value
			}
		}
	}
	return nil
}

// included returns the files an Include names. A relative one is under
// /etc/ssh, and only the last part may hold a pattern.
func (h *hostFacts) included(pattern string) ([]string, error) {
	if !path.IsAbs(pattern) {
		pattern = "/etc/ssh/" + pattern
	}
	pattern = strings.TrimPrefix(path.Clean(pattern), "/")
	dir, last := path.Split(pattern)
	dir = path.Clean(dir)
	if strings.ContainsAny(dir, "*?[") {
		return nil, errors.New("an Include with a pattern for a directory is not followed")
	}
	if !strings.ContainsAny(last, "*?[") {
		if !h.found(pattern) {
			return nil, nil
		}
		return []string{pattern}, nil
	}
	names, err := h.f.dir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range names {
		if ok, err := path.Match(last, name); err == nil && ok {
			out = append(out, path.Join(dir, name))
		}
	}
	return out, nil
}

// The server's settings, and where a system keeps the ones it ships when
// /etc holds none of its own.
var sshdConfigs = []string{"etc/ssh/sshd_config", "usr/etc/ssh/sshd_config"}

// sshd judges whether root may sign in and whether a password is enough.
func (h *hostFacts) sshd() {
	installed := h.found("usr/sbin/sshd", "usr/bin/sshd", "sbin/sshd")
	config := ""
	for _, name := range sshdConfigs {
		present, err := h.f.present(name)
		if err != nil {
			h.unknown("the SSH server's settings", err)
			return
		}
		if present {
			config = name
			break
		}
	}
	if config == "" {
		switch {
		case installed:
			// It does not start without one, so it is somewhere else.
			h.unknown("the SSH server's settings", errors.New("the server is installed and its settings file was not found"))
		case !h.found("usr/sbin/dropbear", "usr/bin/dropbear"):
			// Another SSH server has settings of its own.
			h.props[model.PropSSHRootLogin], h.props[model.PropSSHPasswordAuth] = false, false
		}
		return
	}
	c := &sshdConfig{global: map[string]string{}, matched: map[string][]string{}}
	if err := h.sshdFile(c, config, 0); err != nil {
		h.unknown("the SSH server's settings", err)
		return
	}
	value := func(key, standard string) string {
		if v, ok := c.global[key]; ok {
			return v
		}
		return standard
	}
	// set records an answer unless a Match block gives another one to some.
	set := func(property string, answer bool, weaker bool) {
		if !answer && weaker {
			h.warnings = append(h.warnings, fmt.Sprintf("%s of the machine is unknown: a Match block of the SSH server's settings allows it for some users or addresses", property))
			return
		}
		h.props[property] = answer
	}
	yes := func(key string) bool { return slices.Contains(c.matched[key], "yes") }

	set(model.PropSSHRootLogin, value("permitrootlogin", "prohibit-password") == "yes", yes("permitrootlogin"))

	// A password also goes in through keyboard-interactive, where PAM asks.
	challenge := value("kbdinteractiveauthentication", value("challengeresponseauthentication", "yes"))
	password := value("passwordauthentication", "yes") == "yes" || challenge == "yes" && value("usepam", "no") == "yes"
	weaker := yes("passwordauthentication") || yes("kbdinteractiveauthentication")
	// Each list of AuthenticationMethods is a way in; when all of them ask for a
	// key first, a password alone is not enough.
	if methods := strings.Fields(value("authenticationmethods", "any")); len(methods) > 0 && methods[0] != "any" &&
		!slices.ContainsFunc(methods, func(list string) bool { return !strings.Contains(list, "publickey") }) {
		password = false
	}
	set(model.PropSSHPasswordAuth, password, weaker)
}
