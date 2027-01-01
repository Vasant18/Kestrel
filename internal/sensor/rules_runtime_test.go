package sensor

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Every built-in runtime rule, with what raises it and what must not.
func TestBuiltinRuntimeRules(t *testing.T) {
	set, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(path string) model.RuntimeEvent {
		return model.RuntimeEvent{Kind: "exec", Filename: path, Comm: filepath.Base(path)}
	}
	open := func(comm, path string) model.RuntimeEvent {
		return model.RuntimeEvent{Kind: "file", Comm: comm, Filename: path}
	}
	connect := func(comm, address string, port uint16) model.RuntimeEvent {
		return model.RuntimeEvent{Kind: "connect", Comm: comm, Address: address, Port: port}
	}
	const token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	tests := []struct {
		name  string
		event model.RuntimeEvent
		want  []string
	}{
		{"shadow", open("cat", "/etc/shadow"), []string{"RT-010"}},
		{"shadow by a relative name", open("grep", "shadow"), []string{"RT-010"}},
		{"shadow by a path to be cleaned", open("cat", "/etc//./x/../shadow"), []string{"RT-010"}},
		{"shadow by login", open("sshd", "/etc/shadow"), nil},
		{"a file beside shadow", open("cat", "/etc/shadow-"), nil},
		{"passwd", open("cat", "/etc/passwd"), nil},
		{"ssh key", open("cat", "/root/.ssh/id_ed25519"), []string{"RT-011"}},
		{"ssh key by ssh", open("ssh", "/root/.ssh/id_ed25519"), nil},
		{"ssh key of a user", open("cat", "/home/bob/.ssh/id_rsa"), []string{"RT-011"}},
		{"ssh key of a user by ssh", open("ssh", "/home/bob/.ssh/id_rsa"), nil},
		{"the same names one directory deeper", open("cat", "/home/bob/old/.ssh/id_rsa"), nil},
		{"known hosts", open("cat", "/root/.ssh/known_hosts"), nil},
		{"cloud credentials", open("base64", "/root/.aws/credentials"), []string{"RT-012"}},
		{"cloud credentials of a user", open("cat", "/home/bob/.aws/credentials"), []string{"RT-012"}},
		{"cloud credentials by an application", open("python3", "/root/.aws/credentials"), nil},
		{"token", open("cat", token), []string{"RT-013"}},
		{"token by an application", open("java", token), nil},
		{"runtime socket", open("curl", "/var/run/docker.sock"), []string{"RT-014"}},
		{"runtime socket by the runtime", open("dockerd", "/run/containerd/containerd.sock"), nil},
		{"another socket", open("curl", "/run/app.sock"), nil},
		{"core pattern", open("sh", "/proc/sys/kernel/core_pattern"), []string{"RT-015"}},
		{"another kernel setting", open("sh", "/proc/sys/kernel/hostname"), nil},
		{"module", exec("/sbin/insmod"), []string{"RT-016"}},
		{"namespace", exec("/usr/bin/nsenter"), []string{"RT-017"}},
		{"telnet", exec("/usr/bin/telnet"), []string{"RT-018"}},
		{"listing", exec("/bin/ls"), nil},
		{"metadata by curl", connect("curl", "169.254.169.254", 80), []string{"RT-020"}},
		{"metadata over IPv6", connect("wget", "fd00:ec2::254", 80), []string{"RT-020"}},
		{"metadata by an application", connect("node", "169.254.169.254", 80), []string{"RT-021"}},
		{"metadata by its agent", connect("amazon-ssm-agen", "169.254.169.254", 80), nil},
		{"the resolver at the same address", connect("node", "169.254.169.254", 53), nil},
		{"the credentials of a task", connect("node", "169.254.170.2", 80), nil},
		{"mining pool", connect("xmrig", "203.0.113.9", 3333), []string{"RT-022"}},
		{"the same port at home", connect("node", "10.1.2.3", 3333), nil},
		{"the same port on this machine", connect("node", "127.0.0.1", 3333), nil},
		{"shell to the internet", connect("bash", "198.51.100.4", 443), []string{"RT-023"}},
		{"shell to the internet over IPv6", connect("sh", "2001:db8::4", 4444), []string{"RT-023"}},
		{"shell waiting for a database", connect("bash", "172.18.0.3", 5432), nil},
		{"shell asking itself", connect("sh", "::1", 8080), nil},
		{"application to the internet", connect("node", "198.51.100.4", 443), nil},
	}
	raised := map[string]bool{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, r := range set.Match(tt.event) {
				got = append(got, r.ID)
				raised[r.ID] = true
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
	for _, r := range set.Runtime {
		// RT-001 to RT-003 are older and tested with the pipeline.
		if r.ID >= "RT-010" && !raised[r.ID] {
			t.Errorf("no case raises %s", r.ID)
		}
	}
	// The kernel filter has to accept every path the rules name.
	if _, err := newFilter(set); err != nil {
		t.Error(err)
	}
}
