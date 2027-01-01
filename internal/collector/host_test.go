package collector

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// file is one entry of a made-up file system. A link has a target, a mode of
// fs.ModeNamedPipe makes a pipe.
type file struct {
	content, link string
	mode          fs.FileMode
}

// tree writes the files into a new directory.
func tree(t *testing.T, files map[string]file) string {
	t.Helper()
	root := t.TempDir()
	for name, f := range files {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch {
		case f.link != "":
			err = os.Symlink(f.link, full)
		case f.mode&fs.ModeNamedPipe != 0:
			err = syscall.Mkfifo(full, 0o644)
		case f.mode&fs.ModeDir != 0:
			err = os.MkdirAll(full, 0o755)
		default:
			err = os.WriteFile(full, []byte(f.content), 0o644)
		}
		if err == nil && f.mode != 0 && f.link == "" && f.mode&fs.ModeNamedPipe == 0 {
			err = os.Chmod(full, f.mode.Perm())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// linuxRoot is a small Debian system, changed by more.
func linuxRoot(t *testing.T, more map[string]file) string {
	t.Helper()
	files := map[string]file{
		"etc/os-release":      {link: "../usr/lib/os-release"},
		"etc/machine-id":      {content: "0123456789abcdef0123456789abcdef\n"},
		"etc/hostname":        {content: "web-1\n"},
		"etc/shadow":          {content: "root:*:1::::::\n", mode: 0o640},
		"etc/sudoers":         {content: "root ALL=(ALL) ALL\n", mode: 0o440},
		"usr/sbin/sshd":       {},
		"etc/ssh/sshd_config": {content: "# the settings as installed\n"},
		"etc/ufw/.keep":       {},
		"var/lib/.keep":       {},
		"usr/lib/.keep":       {},
		"etc/apt/.keep":       {},
		"etc/dnf/.keep":       {},
		"etc/yum/.keep":       {},
		"usr/bin/.keep":       {},
		"etc/systemd/.kp":     {},

		"usr/lib/os-release": {content: "ID=debian\nVERSION_ID=\"12\"\n"},
	}
	for name, f := range more {
		files[name] = f
		// Stands for a file of the base system that is not there.
		if f.mode == fs.ModeIrregular {
			delete(files, name)
		}
	}
	return tree(t, files)
}

func facts(t *testing.T, root string) (map[string]any, []string) {
	t.Helper()
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return readHostFacts(rootFiles{r})
}

func TestSSHSettings(t *testing.T) {
	config := func(text string) map[string]file { return map[string]file{"etc/ssh/sshd_config": {content: text}} }
	const unset = "unknown"
	tests := []struct {
		name           string
		files          map[string]file
		root, password any
	}{
		{"defaults", config("# nothing set\n"), false, true},
		{"both refused", config("PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"), false, false},
		{"root allowed", config("permitrootlogin = yes\n"), true, true},
		{"a comment after a tab", config("UsePAM yes\nPermitRootLogin yes\t# temporary\nPasswordAuthentication yes\t# temporary\nKbdInteractiveAuthentication no\n"), true, true},
		{"quoted", config("\"PermitRootLogin\" \"yes\"\nPasswordAuthentication 'no' # x\nKbdInteractiveAuthentication=\"no\"\n"), true, false},
		{"a quote inside a word", config("PermitRootLogin y\"e\"s\n"), true, true},
		{"a hash inside a word is not a comment", config("PermitRootLogin yes#no\n"), false, true},
		{"spaces around the sign", config("\tPermitRootLogin\t=\tyes\r\n"), true, true},
		{"a quote that is not closed", config("PermitRootLogin \"yes\n"), unset, unset},
		{"quoted include and match", map[string]file{
			"etc/ssh/sshd_config": {content: "Include \"/etc/ssh/extra\"\t# more\nMatch User bob\t# one\nPermitRootLogin yes\nMatch \"all\"\t# end\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"},
			"etc/ssh/extra":       {content: "PermitRootLogin no\n"},
		}, unset, false},
		{"settings of the system's own directory", map[string]file{
			"etc/ssh/sshd_config":              {mode: fs.ModeIrregular},
			"usr/etc/ssh/sshd_config":          {content: "Include /etc/ssh/sshd_config.d/*.conf\nInclude /usr/etc/ssh/sshd_config.d/*.conf\n"},
			"etc/ssh/sshd_config.d/10.conf":    {content: "PermitRootLogin yes\n"},
			"usr/etc/ssh/sshd_config.d/1.conf": {content: "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"},
		}, true, false},
		{"keys only for root", config("PermitRootLogin prohibit-password\n"), false, true},
		{"first value wins", config("PermitRootLogin no\nPermitRootLogin yes\n"), false, true},
		{"keyboard-interactive through PAM", config("PasswordAuthentication no\nUsePAM yes\n"), false, true},
		{"keyboard-interactive without PAM", config("PasswordAuthentication no\n"), false, false},
		{"old name of the setting", config("PasswordAuthentication no\nUsePAM yes\nChallengeResponseAuthentication no\n"), false, false},
		{"a key is asked for too", config("AuthenticationMethods publickey,password publickey,keyboard-interactive\n"), false, false},
		{"a password is one way in", config("AuthenticationMethods publickey password\n"), false, true},
		{"included first", map[string]file{
			"etc/ssh/sshd_config":            {content: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"},
			"etc/ssh/sshd_config.d/50.conf":  {content: "PermitRootLogin yes\n"},
			"etc/ssh/sshd_config.d/readme":   {content: "PasswordAuthentication no\n"},
			"etc/ssh/sshd_config.d/10a.conf": {content: "PasswordAuthentication yes\n"},
		}, true, true},
		{"included by a relative name", map[string]file{
			"etc/ssh/sshd_config": {content: "Include extra\n"},
			"etc/ssh/extra":       {content: "PermitRootLogin yes\n"},
		}, true, true},
		{"a match that allows", config("PermitRootLogin no\nPasswordAuthentication no\nMatch Address 192.0.2.0/24\n  PermitRootLogin yes\n  PasswordAuthentication yes\n"), unset, unset},
		{"a match that refuses", config("PermitRootLogin yes\nMatch User bob\nPermitRootLogin no\n"), true, true},
		{"after match all", config("Match User bob\nMatch all\nPermitRootLogin yes\n"), true, true},
		{"includes itself", config("Include sshd_config\nPermitRootLogin no\n"), unset, unset},
		{"a link out of the system", map[string]file{"etc/ssh/sshd_config": {link: "../../../../../../../../etc/passwd"}}, unset, unset},
		{"a pipe", map[string]file{"etc/ssh/sshd_config": {mode: fs.ModeNamedPipe}}, unset, unset},
		{"too large", config(strings.Repeat("#", maxHostFile+1)), unset, unset},
		{"not readable", map[string]file{"etc/ssh/sshd_config": {content: "PermitRootLogin no\n", mode: 0o200}}, unset, unset},
		{"an absolute link inside the system", map[string]file{
			"etc/ssh/sshd_config": {link: "/usr/lib/sshd_config"},
			"usr/lib/sshd_config": {content: "PermitRootLogin yes\n"},
		}, true, true},
		// sshd does not start without a settings file, so one that was not
		// found is somewhere else.
		{"no settings file, server there", map[string]file{"etc/ssh/sshd_config": {mode: fs.ModeIrregular}}, unset, unset},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "not readable" && os.Geteuid() == 0 {
				t.Skip("root reads everything")
			}
			start := time.Now()
			got, warnings := facts(t, linuxRoot(t, tt.files))
			if time.Since(start) > 10*time.Second {
				t.Fatal("reading did not end")
			}
			for name, want := range map[string]any{model.PropSSHRootLogin: tt.root, model.PropSSHPasswordAuth: tt.password} {
				v, known := got[name]
				if want == unset {
					if known {
						t.Errorf("%s = %v, want unknown", name, v)
					}
					if len(warnings) == 0 {
						t.Errorf("%s is unknown without a warning", name)
					}
				} else if v != want {
					t.Errorf("%s = %v, want %v (%q)", name, v, want, warnings)
				}
			}
		})
	}
}

func TestNoSSHServer(t *testing.T) {
	root := linuxRoot(t, map[string]file{"etc/ssh/sshd_config": {mode: fs.ModeIrregular}})
	if err := os.Remove(filepath.Join(root, "usr/sbin/sshd")); err != nil {
		t.Fatal(err)
	}
	got, _ := facts(t, root)
	if got[model.PropSSHRootLogin] != false || got[model.PropSSHPasswordAuth] != false {
		t.Errorf("no server: %v", got)
	}
	// Dropbear has settings of its own.
	if err := os.WriteFile(filepath.Join(root, "usr/sbin/dropbear"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	got, _ = facts(t, root)
	if _, known := got[model.PropSSHRootLogin]; known {
		t.Errorf("dropbear: %v", got)
	}
}

func TestPasswordAndSudoFiles(t *testing.T) {
	tests := []struct {
		name          string
		files         map[string]file
		shadow, sudo  any
		onlyNotAsRoot bool
	}{
		{"as installed", nil, false, false, false},
		{"hashes readable by all", map[string]file{"etc/shadow": {mode: 0o644}}, true, false, false},
		{"hashes writable by the group", map[string]file{"etc/shadow": {mode: 0o660}}, true, false, false},
		{"hashes for root alone", map[string]file{"etc/shadow": {mode: 0o600}}, false, false, false},
		{"sudoers writable by all", map[string]file{"etc/sudoers": {mode: 0o446}}, false, true, false},
		{"sudoers writable by the group", map[string]file{"etc/sudoers": {mode: 0o460}}, false, true, false},
		{"a rule file writable by all", map[string]file{"etc/sudoers.d/ci": {mode: 0o666}}, false, true, false},
		{"the rule directory writable by all", map[string]file{"etc/sudoers.d": {mode: fs.ModeDir | 0o777}}, false, true, false},
		{"rules that can not be listed", map[string]file{"etc/sudoers.d": {mode: fs.ModeDir | 0o100}}, false, "unknown", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.onlyNotAsRoot && os.Geteuid() == 0 {
				t.Skip("root reads everything")
			}
			got, _ := facts(t, linuxRoot(t, tt.files))
			for name, want := range map[string]any{model.PropShadowOpen: tt.shadow, model.PropSudoersOpen: tt.sudo} {
				if v, known := got[name]; want == "unknown" && known || want != "unknown" && v != want {
					t.Errorf("%s = %v, want %v", name, v, want)
				}
			}
		})
	}
}

func TestUpdatesAndFirewall(t *testing.T) {
	const periodic = "etc/apt/apt.conf.d/20auto-upgrades"
	apt := func(conf string, more map[string]file) map[string]file {
		files := map[string]file{
			"var/lib/dpkg/status":         {},
			"usr/bin/unattended-upgrade":  {},
			periodic:                      {content: conf},
			"etc/apt/apt.conf.d/01first":  {content: "APT::Periodic::Unattended-Upgrade \"0\";\n"},
			"etc/apt/apt.conf.d/99ignore": {content: "// APT::Periodic::Unattended-Upgrade \"0\";\n"},
		}
		for name, f := range more {
			files[name] = f
		}
		return files
	}
	wants := func(target, unit string) string { return "etc/systemd/system/" + target + ".wants/" + unit }
	tests := []struct {
		name              string
		files             map[string]file
		updates, firewall any
	}{
		{"nothing known", nil, nil, nil},
		{"apt on", apt(`APT::Periodic::Unattended-Upgrade "1";`, nil), true, nil},
		{"apt on, in braces", apt("APT {\n  Periodic {\n    Unattended-Upgrade \"1\";\n  };\n};", nil), true, nil},
		{"apt off", apt(`APT::Periodic::Unattended-Upgrade "0";`, nil), false, nil},
		{"apt not set", apt("", map[string]file{"etc/apt/apt.conf.d/01first": {}}), false, nil},
		{"apt timer masked", apt(`APT::Periodic::Unattended-Upgrade "1";`,
			map[string]file{"etc/systemd/system/apt-daily-upgrade.timer": {link: "/dev/null"}}), false, nil},
		{"apt reads only some names", apt(`APT::Periodic::Unattended-Upgrade "0";`, map[string]file{
			periodic + ".ucf-dist":             {content: `APT::Periodic::Unattended-Upgrade "1";`},
			"etc/apt/apt.conf.d/99on.dpkg-old": {content: `APT::Periodic::Unattended-Upgrade "1";`},
			"etc/apt/apt.conf.d/99on~":         {content: `APT::Periodic::Unattended-Upgrade "1";`},
			"etc/apt/apt.conf.d/.99on":         {content: `APT::Periodic::Unattended-Upgrade "1";`},
			"etc/apt/apt.conf.d/99 on":         {content: `APT::Periodic::Unattended-Upgrade "1";`},
		}), false, nil},
		{"apt reads .conf", apt(`APT::Periodic::Unattended-Upgrade "0";`, map[string]file{
			"etc/apt/apt.conf.d/99_local-1.2.conf": {content: `APT::Periodic::Unattended-Upgrade "1";`},
		}), true, nil},
		{"apt without the package", map[string]file{"var/lib/dpkg/status": {}, periodic: {content: `APT::Periodic::Unattended-Upgrade "1";`}}, false, nil},
		{"dnf install timer", map[string]file{"etc/dnf/dnf.conf": {}, wants("timers.target", "dnf-automatic-install.timer"): {link: "/usr/lib/x"}}, true, nil},
		{"dnf applies", map[string]file{"etc/dnf/dnf.conf": {}, wants("timers.target", "dnf-automatic.timer"): {link: "/usr/lib/x"},
			"etc/dnf/automatic.conf": {content: "[commands]\napply_updates = yes\n"}}, true, nil},
		{"dnf only downloads", map[string]file{"etc/dnf/dnf.conf": {}, wants("timers.target", "dnf-automatic.timer"): {link: "/usr/lib/x"},
			"etc/dnf/automatic.conf": {content: "[commands]\napply_updates = no\n"}}, false, nil},
		{"dnf without a timer", map[string]file{"etc/dnf/dnf.conf": {}}, false, nil},
		{"an image based system", map[string]file{"usr/bin/rpm-ostree": {}, "etc/dnf/dnf.conf": {}}, nil, nil},
		{"ufw on", map[string]file{"etc/ufw/ufw.conf": {content: "ENABLED=yes\n"}}, nil, true},
		{"ufw off", map[string]file{"etc/ufw/ufw.conf": {content: "# ENABLED=yes\nENABLED=no\n"}}, nil, false},
		{"ufw off, firewalld on", map[string]file{"etc/ufw/ufw.conf": {content: "ENABLED=no\n"},
			wants("multi-user.target", "firewalld.service"): {link: "/usr/lib/x"}}, nil, true},
		{"nftables installed, not enabled", map[string]file{"usr/sbin/nft": {}}, nil, false},
		{"nftables enabled", map[string]file{"usr/sbin/nft": {}, wants("sysinit.target", "nftables.service"): {link: "/usr/lib/x"}}, nil, true},
		{"saved iptables rules", map[string]file{"usr/sbin/netfilter-persistent": {}, "etc/iptables/rules.v4": {},
			wants("multi-user.target", "netfilter-persistent.service"): {link: "/usr/lib/x"}}, nil, true},
		{"ufw settings that lead outside", map[string]file{"etc/ufw/ufw.conf": {link: "../../../../../../../etc/hosts"}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := facts(t, linuxRoot(t, tt.files))
			if got[model.PropAutoUpdate] != tt.updates || got[model.PropHostFirewall] != tt.firewall {
				t.Errorf("auto_update = %v, host_firewall = %v", got[model.PropAutoUpdate], got[model.PropHostFirewall])
			}
		})
	}
}

// A tree that can not be trusted must not lead a read outside it.
func TestLinksStayInside(t *testing.T) {
	outside := tree(t, map[string]file{"secret": {content: "i-0123456789abcdef0\n"}})
	root := tree(t, map[string]file{
		"absolute": {link: filepath.Join(outside, "secret")},
		"relative": {link: "../../../../../../../../../.." + filepath.Join(outside, "secret")},
		"dir":      {link: outside},
		"loop":     {link: "loop"},
	})
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"absolute", "relative", "dir/secret", "loop"} {
		if data, err := (rootFiles{r}).read(name, 100); err == nil {
			t.Errorf("%s was read: %q", name, data)
		}
	}
}

func TestInstanceID(t *testing.T) {
	const dmi = "sys/class/dmi/id/"
	const azureID = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/RG/providers/Microsoft.Compute/virtualMachines/Web-1"
	data := func(meta string) file { return file{content: `{"ds":{"meta_data":` + meta + `}}`} }
	amazon := file{content: "Amazon EC2\n"}
	azure := file{content: "7783-7084-3265-9085-8269-3286-77\n"}
	google := file{content: "Google Compute Engine\n"}
	gce := data(`{"local-hostname":"web-1.us-central1-a.c.my-project.internal","availability-zone":"projects/123456789012/zones/us-central1-a"}`)
	tests := []struct {
		name  string
		files map[string]file
		want  string
	}{
		{"nothing", nil, ""},
		{"aws from the firmware", map[string]file{dmi + "sys_vendor": amazon, dmi + "board_asset_tag": {content: "i-0123456789abcdef0\n"}}, "aws:i-0123456789abcdef0"},
		{"aws from cloud-init", map[string]file{dmi + "sys_vendor": amazon, "var/lib/cloud/data/instance-id": {content: "i-0abc1234\n"}}, "aws:i-0abc1234"},
		{"aws on the older hypervisor", map[string]file{dmi + "product_version": {content: "4.11.amazon\n"}, "var/lib/cloud/data/instance-id": {content: "i-0abc1234\n"}}, "aws:i-0abc1234"},
		{"the same form elsewhere", map[string]file{dmi + "sys_vendor": {content: "OpenStack Foundation\n"}, "var/lib/cloud/data/instance-id": {content: "i-00000001\n"}}, ""},
		{"not an id", map[string]file{dmi + "sys_vendor": amazon, dmi + "board_asset_tag": {content: "i-1; rm\n"}}, ""},
		{"azure", map[string]file{dmi + "chassis_asset_tag": azure, "run/cloud-init/instance-data.json": data(`{"imds":{"compute":{"resourceId":"` + azureID + `"}}}`)}, "azure:" + strings.ToLower(azureID)},
		{"azure with another kind of id", map[string]file{dmi + "chassis_asset_tag": azure, "run/cloud-init/instance-data.json": data(`{"imds":{"compute":{"resourceId":"/subscriptions/x"}}}`)}, ""},
		{"gcp", map[string]file{dmi + "product_name": google, "run/cloud-init/instance-data.json": gce}, "gcp:my-project/us-central1-a/web-1"},
		{"gcp without the zone in the name", map[string]file{dmi + "product_name": google, "run/cloud-init/instance-data.json": data(`{"local-hostname":"web-1.c.my-project.internal","availability-zone":"projects/1/zones/europe-west1-b"}`)}, "gcp:my-project/europe-west1-b/web-1"},
		{"gcp with a name of its own", map[string]file{dmi + "product_name": google, "run/cloud-init/instance-data.json": data(`{"local-hostname":"web.example.com","availability-zone":"projects/1/zones/europe-west1-b"}`)}, ""},
		{"cloud-init says gcp, the firmware does not", map[string]file{"run/cloud-init/instance-data.json": gce}, ""},
		{"not json", map[string]file{dmi + "product_name": google, "run/cloud-init/instance-data.json": {content: "{"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := os.OpenRoot(tree(t, tt.files))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if got := instanceID(rootFiles{r}); got != tt.want {
				t.Errorf("instance_id = %q, want %q", got, tt.want)
			}
		})
	}
}

func hostScan(t *testing.T, root string, o TrivyOptions) (*model.Scan, model.Node) {
	t.Helper()
	h, err := NewHost(HostOptions{Root: root, Trivy: o})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id := machineHash("0123456789abcdef0123456789abcdef")
	return got, node(t, got.Nodes, "machine:host:"+id)
}

func TestHostScan(t *testing.T) {
	emptyHome(t)
	root := linuxRoot(t, map[string]file{
		"sys/class/dmi/id/sys_vendor":      {content: "Amazon EC2\n"},
		"sys/class/dmi/id/board_asset_tag": {content: "i-0123456789abcdef0\n"},
	})
	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_rootfs.json")+"'")
	got, m := hostScan(t, root, TrivyOptions{Path: program})

	args := "rootfs --format json --debug --no-progress --scanners vuln"
	for _, dir := range notTheMachine {
		args += " --skip-dirs " + filepath.Join(root, dir)
	}
	args += " --disable-telemetry --skip-version-check --timeout 30m0s -- " + root
	if c := lines(t, calls); !slices.Equal(c, []string{args}) {
		t.Errorf("calls = %q, want %q", c, args)
	}
	if got.Source.Kind != model.SourceHost || got.Source.Label != "web-1" || !got.Complete {
		t.Errorf("source = %+v, warnings = %q", got.Source, got.Warnings)
	}
	for name, v := range map[string]any{
		model.PropProvider: "host", model.PropHostScanned: true, model.PropOS: "debian 12.15",
		model.PropInstanceID: "aws:i-0123456789abcdef0", model.PropCVEScan: model.CVEScanOK,
		model.PropEndOfLife: false, model.PropShadowOpen: false, model.PropSSHPasswordAuth: true,
	} {
		if m.Properties[name] != v {
			t.Errorf("%s = %v, want %v", name, m.Properties[name], v)
		}
	}
	if m.Properties[model.PropRunning] != nil {
		t.Error("a directory is not known to be a running machine")
	}
	if n := len(edgesFrom(got.Edges, m.ID, model.EdgeHasCVE)); n != 5 {
		t.Errorf("%d vulnerabilities", n)
	}
	if err := model.CheckProperties(m.Properties); err != nil {
		t.Error(err)
	}
}

// Trivy ends well and reports nothing wrong when it could not read the list of
// packages.
func TestHostScanSaysWhatWasNotRead(t *testing.T) {
	emptyHome(t)
	const empty = `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[{"Class":"os-pkgs"}]}`
	logged := "2026-12-30T20:42:56Z\tDEBUG\t[analyzer] Permission error\tfile_path=\"var/lib/dpkg/status\"\n" +
		"2026-12-30T20:42:56Z\tWARN\tNo OS package is detected. Make sure you haven't deleted any files.\n"
	log := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(log, []byte(logged), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"logged":      "cat '" + log + "' >&2; echo '" + empty + "'",
		"not logged":  "echo '" + empty + "'",
		"with others": "cat '" + log + "' >&2; cat '" + fixture(t, "trivy_rootfs.json") + "'",
	} {
		t.Run(name, func(t *testing.T) {
			program, _ := fakeTrivy(t, body)
			got, m := hostScan(t, linuxRoot(t, nil), TrivyOptions{Path: program})
			if m.Properties[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
				t.Errorf("properties = %v, warnings = %q", m.Properties, got.Warnings)
			}
			if _, known := m.Properties[model.PropEndOfLife]; known {
				t.Error("end of life is said of a system that was not read")
			}
			if name != "not logged" && !strings.Contains(strings.Join(got.Warnings, "\n"), "var/lib/dpkg/status") {
				t.Errorf("warnings = %q", got.Warnings)
			}
		})
	}
}

func TestHostScanWithoutTrivyOrSystem(t *testing.T) {
	emptyHome(t)
	missingPath := filepath.Join(t.TempDir(), "none")
	got, m := hostScan(t, linuxRoot(t, nil), TrivyOptions{Path: missingPath})
	if m.Properties[model.PropCVEScan] != model.CVEScanUnavailable || got.Complete || m.Properties[model.PropShadowOpen] != false {
		t.Errorf("%v %q", m.Properties, got.Warnings)
	}
	got, m = hostScan(t, linuxRoot(t, nil), TrivyOptions{Path: missingPath, Skip: true})
	if m.Properties[model.PropCVEScan] != model.CVEScanSkipped || !got.Complete {
		t.Errorf("%v %q", m.Properties, got.Warnings)
	}
	program, _ := fakeTrivy(t, "echo boom >&2; exit 1")
	got, m = hostScan(t, linuxRoot(t, nil), TrivyOptions{Path: program})
	if m.Properties[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
		t.Errorf("%v %q", m.Properties, got.Warnings)
	}

	h, err := NewHost(HostOptions{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Scan(context.Background()); err == nil {
		t.Error("an empty directory was taken for a system")
	}
	if _, err := NewHost(HostOptions{Root: missingPath}); err == nil {
		t.Error("a root that is not there was accepted")
	}
}

// The machine Docker runs on is not one whose files were read, so the rules for
// hosts must not be asked about it.
func TestDockerMachineIsNotAReadHost(t *testing.T) {
	b := model.NewBuilder()
	addMachine(b, hostSource(model.SourceDocker, "abc", "web-1"))
	if p := b.Nodes()[0].Properties; p[model.PropProvider] != model.SourceDocker || p[model.PropHostScanned] != nil {
		t.Errorf("%v", p)
	}
}
