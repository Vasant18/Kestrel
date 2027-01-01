package admission

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/rules"
)

func askAs(t *testing.T, h *Handler, user, operation string, object, old any) *response {
	t.Helper()
	body, err := json.Marshal(m{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": m{"uid": "u-1", "namespace": "shop", "operation": operation, "userInfo": m{"username": user}, "object": object, "oldObject": old}})
	if err != nil {
		t.Fatal(err)
	}
	_, got := post(h, strings.NewReader(string(body)))
	if got == nil {
		t.Fatal("no answer")
	}
	return got
}

// Anyone can write an owner into a pod. It counts only when the controller that
// makes such pods is the one asking.
func TestOwnerIsNotTakenOnTrust(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"daemonset/agent", "deployment/web", "cronjob/backup"} {
		set.Exceptions = append(set.Exceptions, rules.Exception{Rule: "KUBE-WL-001", Resource: "workload:kubernetes:c1/shop/" + resource, Reason: "agreed"})
	}
	h := handler(t, Options{Rules: set, Mode: ModeDeny, Cluster: "c1"})
	claim := func(kind, owner, hash string) m {
		p := pod(m{"securityContext": m{"privileged": true}})
		p["metadata"] = m{"name": "attacker", "labels": m{"pod-template-hash": hash}, "ownerReferences": []any{m{"apiVersion": "apps/v1", "kind": kind, "name": owner, "uid": "u", "controller": true}}}
		return p
	}
	controller := func(name string) string { return "system:serviceaccount:kube-system:" + name }
	job := func() m {
		return m{"kind": "Job", "metadata": m{"name": "backup-1", "ownerReferences": []any{m{"kind": "CronJob", "name": "backup", "controller": true}}},
			"spec": m{"template": m{"spec": privileged["spec"]}}}
	}
	for _, tt := range []struct {
		name, user string
		object     m
		allowed    bool
	}{
		{"a person claims a daemon set", "jane", claim("DaemonSet", "agent", ""), false},
		{"another service account", "system:serviceaccount:shop:daemon-set-controller", claim("DaemonSet", "agent", ""), false},
		{"the controller of another kind", controller("replicaset-controller"), claim("DaemonSet", "agent", ""), false},
		{"the daemon set controller", controller("daemon-set-controller"), claim("DaemonSet", "agent", ""), true},
		{"one controller manager for all", "system:kube-controller-manager", claim("DaemonSet", "agent", ""), true},
		{"a person claims a deployment's replica set", "jane", claim("ReplicaSet", "web-abc", "abc"), false},
		{"the replica set controller", controller("replicaset-controller"), claim("ReplicaSet", "web-abc", "abc"), true},
		{"a person claims a cron job", "jane", job(), false},
		{"the cron job controller", controller("cronjob-controller"), job(), true},
		{"nobody is named", "", claim("DaemonSet", "agent", ""), false},
	} {
		if got := askAs(t, h, tt.user, "CREATE", tt.object, nil); got.Allowed != tt.allowed {
			t.Errorf("%s: allowed %v, said %q", tt.name, got.Allowed, said(got))
		}
	}
}

// A change is refused for what it adds, also when a rule already found
// something in what was there.
func TestUpdateThatAddsToAFinding(t *testing.T) {
	h := handler(t, Options{Mode: ModeDeny})
	// spec builds a deployment: paths of the node to mount, capabilities and more.
	type parts struct {
		paths, caps, variables []string
		ports                  []int
		containers             []m
		image                  string
		ephemeral              []any
		replicas               int
		hostPID                bool
	}
	build := func(p parts) m {
		image := p.image
		if image == "" {
			image = "registry.example.com/c:1.0"
		}
		var volumes, mounts, env, ports []any
		for i, path := range p.paths {
			name := "v" + string(rune('a'+i))
			volumes = append(volumes, m{"name": name, "hostPath": m{"path": path}})
			mounts = append(mounts, m{"name": name, "mountPath": "/m/" + name})
		}
		for _, v := range p.variables {
			env = append(env, m{"name": v, "value": "hunter2-" + "not-real-password"})
		}
		for _, port := range p.ports {
			ports = append(ports, m{"containerPort": port, "hostPort": port})
		}
		first := m{"name": "c", "image": image, "volumeMounts": mounts, "env": env, "ports": ports,
			"securityContext": m{"capabilities": m{"add": p.caps}}}
		containers := []any{first}
		for _, c := range p.containers {
			containers = append(containers, c)
		}
		return m{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": m{"name": "d"}, "spec": m{"replicas": p.replicas,
			"template": m{"spec": m{"containers": containers, "volumes": volumes, "ephemeralContainers": p.ephemeral, "hostPID": p.hostPID}}}}
	}
	privilegedContainer := func(name string) m {
		return m{"name": name, "image": "registry.example.com/x:1", "securityContext": m{"privileged": true}}
	}
	base := parts{paths: []string{"/etc/ssl/certs"}, caps: []string{"NET_ADMIN"}, variables: []string{"DB_PASSWORD"}, ports: []int{8080}, containers: []m{privilegedContainer("p")}}
	with := func(change func(*parts)) parts {
		out := base
		change(&out)
		return out
	}
	for _, tt := range []struct {
		name    string
		new     parts
		allowed bool
		says    string
	}{
		{"nothing changes", base, true, "KUBE-WL-001"},
		{"more replicas", with(func(p *parts) { p.replicas = 3 }), true, ""},
		{"a new image of a container that nothing empowers", with(func(p *parts) {
			p.containers = append([]m{}, p.containers...)
		}), true, ""},
		{"something taken away", with(func(p *parts) { p.containers = nil }), true, ""},
		{"the runtime socket", with(func(p *parts) { p.paths = []string{"/etc/ssl/certs", "/var/run/docker.sock"} }), false, "KUBE-WL-005"},
		{"the node's root instead", with(func(p *parts) { p.paths = []string{"/"} }), false, "KUBE-WL-005"},
		{"a capability", with(func(p *parts) { p.caps = []string{"NET_ADMIN", "SYS_MODULE"} }), false, "KUBE-WL-007"},
		{"a second privileged container", with(func(p *parts) { p.containers = []m{privilegedContainer("p"), privilegedContainer("q")} }), false, "KUBE-WL-001"},
		{"a privileged debugging container", with(func(p *parts) {
			p.ephemeral = []any{m{"name": "dbg", "image": "registry.example.com/dbg:1", "securityContext": m{"privileged": true}}}
		}), false, "KUBE-WL-001"},
		{"another image in the privileged container", with(func(p *parts) {
			c := privilegedContainer("p")
			c["image"] = "registry.example.com/other:1"
			p.containers = []m{c}
		}), false, "KUBE-WL-001"},
		{"another written credential", with(func(p *parts) { p.variables = []string{"DB_PASSWORD", "API_TOKEN"} }), false, "KUBE-WL-023"},
		{"the node's processes", with(func(p *parts) { p.hostPID = true }), false, "KUBE-WL-002"},
	} {
		got := askAs(t, h, "jane", "UPDATE", build(tt.new), build(base))
		if got.Allowed != tt.allowed || !strings.Contains(said(got), tt.says) {
			t.Errorf("%s: allowed %v, said %q", tt.name, got.Allowed, said(got))
		}
		if strings.Contains(said(got), "hunter2") {
			t.Errorf("%s: a value is in the answer", tt.name)
		}
	}
	// What is MEDIUM stays a warning, however much is added.
	old := with(func(p *parts) { *p = parts{ports: []int{8080}} })
	if got := askAs(t, h, "jane", "UPDATE", build(parts{ports: []int{8080, 8081}}), build(old)); !got.Allowed {
		t.Errorf("another host port: %q", said(got))
	}
}
