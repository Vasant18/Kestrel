package collector

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// hostFacts reads a few settings of a machine from its files. A fact that could
// not be read is left out and named in a warning.
type hostFacts struct {
	f        rootFiles
	props    map[string]any
	warnings []string
}

func readHostFacts(f rootFiles) (map[string]any, []string) {
	h := &hostFacts{f: f, props: map[string]any{}}
	h.sshd()
	h.shadow()
	h.sudoers()
	h.updates()
	h.firewall()
	return h.props, h.warnings
}

func (h *hostFacts) unknown(what string, err error) {
	h.warnings = append(h.warnings, fmt.Sprintf("unknown on this machine: %s (%s)", what, reason(err)))
}

// found reports whether one of the names exists.
func (h *hostFacts) found(names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		ok, _ := h.f.present(name)
		return ok
	})
}

// shadow: the password hashes must not be open to others, nor writable by the
// group that may read them.
func (h *hostFacts) shadow() {
	info, err := h.f.info("etc/shadow")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		h.props[model.PropShadowOpen] = false
	case err != nil:
		h.unknown("who can read the password file", err)
	default:
		h.props[model.PropShadowOpen] = info.Mode().Perm()&0o026 != 0
	}
}

func (h *hostFacts) sudoers() {
	files := []string{"etc/sudoers"}
	names, err := h.f.dir("etc/sudoers.d")
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		h.unknown("who can change the sudo rules", err)
		return
	default:
		files = append(files, "etc/sudoers.d")
		for _, name := range names {
			files = append(files, "etc/sudoers.d/"+name)
		}
	}
	open := false
	for _, name := range files {
		info, err := h.f.info(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			h.unknown("who can change the sudo rules", err)
			return
		}
		open = open || info.Mode().Perm()&0o022 != 0
	}
	h.props[model.PropSudoersOpen] = open
}

// enabled reports whether systemd starts a unit, by the link that enabling it
// makes.
func (h *hostFacts) enabled(target string, units ...string) bool {
	for _, unit := range units {
		if h.found("etc/systemd/system/" + target + ".wants/" + unit) {
			return true
		}
	}
	return false
}

// updates says whether security updates are installed without anyone asking,
// for the systems where that has one well-known setting.
func (h *hostFacts) updates() {
	switch {
	case h.found("usr/bin/rpm-ostree"):
		// Updated as a whole image, by whoever runs it.
	case h.found("var/lib/dpkg/status"):
		h.aptUpdates()
	case h.found("etc/dnf/dnf.conf", "etc/yum.conf"):
		h.dnfUpdates()
	}
}

func (h *hostFacts) aptUpdates() {
	if !h.found("usr/bin/unattended-upgrade") {
		h.props[model.PropAutoUpdate] = false
		return
	}
	// A unit linked to /dev/null is masked.
	if target, err := h.f.root.Readlink("etc/systemd/system/apt-daily-upgrade.timer"); err == nil && target == "/dev/null" {
		h.props[model.PropAutoUpdate] = false
		return
	}
	names, err := h.f.dir("etc/apt/apt.conf.d")
	if errors.Is(err, fs.ErrNotExist) {
		names, err = nil, nil
	}
	if err != nil {
		h.unknown("whether updates install themselves", err)
		return
	}
	files := []string{}
	for _, name := range names {
		if aptReads(name) {
			files = append(files, "etc/apt/apt.conf.d/"+name)
		}
	}
	value := ""
	// apt.conf is read after the directory, and the last value wins.
	for _, name := range append(files, "etc/apt/apt.conf") {
		data, err := h.f.read(name, maxHostFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			h.unknown("whether updates install themselves", err)
			return
		}
		if v, ok := aptPeriodic(string(data)); ok {
			value = v
		}
	}
	h.props[model.PropAutoUpdate] = value != "" && value != "0"
}

var aptName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

// aptReads follows apt.conf(5): letters, digits, "-", "_" and ".", with no
// extension or "conf". A file a package upgrade left beside the real one, such
// as 20auto-upgrades.ucf-dist, is not read.
func aptReads(name string) bool {
	ext := path.Ext(name)
	return aptName.MatchString(name) && (ext == "" || ext == ".conf")
}

// aptPeriodic returns the last value of APT::Periodic::Unattended-Upgrade in a
// file, written flat or inside braces.
func aptPeriodic(text string) (value string, found bool) {
	const want = "apt::periodic::unattended-upgrade"
	var scope []string
	var words []string
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "//")
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		line = strings.NewReplacer("{", " { ", "}", " } ", ";", " ; ").Replace(line)
		for _, word := range strings.Fields(line) {
			switch word {
			case "{":
				scope = append(scope, strings.ToLower(strings.Join(words, "")))
				words = nil
			case "}":
				scope = scope[:max(len(scope)-1, 0)]
				words = nil
			case ";":
				if len(words) == 2 {
					name := strings.Join(append(slices.Clone(scope), strings.ToLower(words[0])), "::")
					if name == want {
						value, found = strings.Trim(words[1], `"`), true
					}
				}
				words = nil
			default:
				words = append(words, word)
			}
		}
		if len(scope) > 16 || len(words) > 64 {
			return value, found
		}
	}
	return value, found
}

func (h *hostFacts) dnfUpdates() {
	if h.enabled("timers.target", "dnf-automatic-install.timer") {
		h.props[model.PropAutoUpdate] = true
		return
	}
	var config string
	switch {
	case h.enabled("timers.target", "dnf-automatic.timer", "dnf5-automatic.timer"):
		config = "etc/dnf/automatic.conf"
	case h.enabled("multi-user.target", "yum-cron.service"):
		config = "etc/yum/yum-cron.conf"
	default:
		h.props[model.PropAutoUpdate] = false
		return
	}
	data, err := h.f.read(config, maxHostFile)
	if err != nil {
		h.unknown("whether updates install themselves", err)
		return
	}
	apply := false
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "apply_updates" {
			apply = slices.Contains([]string{"yes", "true", "1"}, strings.ToLower(strings.TrimSpace(value)))
		}
	}
	h.props[model.PropAutoUpdate] = apply
}

// firewall says whether a firewall of the machine is set to start. When none of
// the usual tools is there, rules may still be loaded some other way, so the
// answer stays unknown.
func (h *hostFacts) firewall() {
	on := h.enabled("multi-user.target", "firewalld.service") ||
		h.enabled("multi-user.target", "nftables.service") || h.enabled("sysinit.target", "nftables.service") ||
		h.enabled("multi-user.target", "netfilter-persistent.service") && h.found("etc/iptables/rules.v4") ||
		h.enabled("basic.target", "iptables.service") || h.enabled("multi-user.target", "iptables.service")
	known := h.found("usr/sbin/firewalld", "usr/sbin/nft", "usr/sbin/netfilter-persistent")

	data, err := h.f.read("etc/ufw/ufw.conf", maxHostFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil && !on:
		h.unknown("whether a firewall runs", err)
		return
	case err == nil:
		known = true
		for _, line := range strings.Split(string(data), "\n") {
			if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok && key == "ENABLED" {
				on = on || strings.EqualFold(strings.Trim(value, `"'`), "yes")
			}
		}
	}
	if on || known {
		h.props[model.PropHostFirewall] = on
	}
}
