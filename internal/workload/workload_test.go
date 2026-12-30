package workload

import "testing"

func TestRoot(t *testing.T) {
	for user, want := range map[string]bool{
		"": true, "root": true, "0": true, "00": true, "0:0": true, "root:wheel": true, "0:1000": true,
		":1000": true, "1000": false, "1000:0": false, "nginx": false, "rootless": false, "10": false,
	} {
		if got := IsRoot(user); got != want {
			t.Errorf("IsRoot(%q) = %v", user, got)
		}
	}
}

func TestPrivileged(t *testing.T) {
	tests := []struct {
		flag bool
		caps []string
		want bool
	}{
		{true, nil, true},
		{false, nil, false},
		{false, []string{"NET_ADMIN"}, false},
		{false, []string{"SYS_ADMIN"}, true},
		{false, []string{"CAP_SYS_ADMIN"}, true},
		{false, []string{"all"}, true},
	}
	for _, tt := range tests {
		if got := Privileged(tt.flag, tt.caps); got != tt.want {
			t.Errorf("Privileged(%v, %v) = %v", tt.flag, tt.caps, got)
		}
	}
}

func TestSensitivePaths(t *testing.T) {
	tests := []struct {
		path string
		rw   bool
		want bool
	}{
		{"/", false, true},
		{"/etc", false, true},
		{"/etc/shadow", false, true},
		{"/etc/nginx/conf.d", true, true},
		{"/proc", true, true},
		{"/var", true, true},
		{"/var/lib", true, true},
		{"/var/lib/docker/volumes", true, true},
		{"/var/run", true, true},
		{"/var/run/docker.sock", false, true},
		{"/srv/alt/docker.sock", false, true},
		{"/run/containerd/containerd.sock", true, true},
		{"/tmp/podman.sock", true, true},
		{"/etc/localtime", false, false},
		{"/etc/localtime", true, true},
		{"/etc/timezone", false, false},
		{"/etc/resolv.conf", false, false},
		{"/var/log", true, false},
		{"/srv/data", true, false},
		{"/etcetera", true, false},
		{"/home/app/runbook", true, false},
	}
	for _, tt := range tests {
		if got := SensitiveReason(tt.path, tt.rw) != ""; got != tt.want {
			t.Errorf("sensitive(%q, rw=%v) = %v", tt.path, tt.rw, got)
		}
	}
}
