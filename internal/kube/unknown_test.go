package kube

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func pod1(name, namespace, account string, fields m) m {
	spec := m{"serviceAccountName": account, "containers": []any{m{"name": "c", "image": "c:1"}}}
	for k, v := range fields {
		spec[k] = v
	}
	return with(obj(name, namespace, m{"labels": m{"app": name}}), m{"spec": spec, "status": m{"phase": "Running"}})
}

func roleOf(name, namespace string, rules ...m) m {
	list := []any{}
	for _, r := range rules {
		list = append(list, r)
	}
	return with(obj(name, namespace, nil), m{"rules": list})
}

func bindRole(name, namespace string, subjects ...m) m {
	list := []any{}
	for _, s := range subjects {
		list = append(list, s)
	}
	return with(obj(name, namespace, nil), m{"roleRef": m{"kind": "Role", "name": name}, "subjects": list})
}

// escalationCluster has an account with a right that is an escalation only when
// there is a stronger account to use it on.
func escalationCluster(rule m) map[string][]any {
	return map[string][]any{
		"namespaces":          {obj("kube-system", "", m{"uid": testCluster}), obj("app", "", nil)},
		"serviceaccounts":     {obj("admin", "app", nil), obj("dev", "app", nil)},
		"pods":                {pod1("w", "app", "admin", nil), pod1("d", "app", "dev", nil)},
		"clusterroles":        {clusterRole("cluster-admin", nil, grant("*", "*", "*"))},
		"roles":               {roleOf("use", "app", rule)},
		"rolebindings":        {bindRole("use", "app", sa("app", "dev"), m{"kind": "User", "name": "jane"})},
		"clusterrolebindings": {bindCluster("admin", "cluster-admin", sa("app", "admin"))},
	}
}

// What can not be said without a list is left out, not stored as "no".
func TestEscalationUnknownWithoutTheLists(t *testing.T) {
	rules := map[string]m{
		"create pods": grant("create", "", "pods"),
		"exec":        grant("create", "", "pods/exec"),
		"tokens":      grant("create", "", "serviceaccounts/token"),
		"impersonate": {"verbs": []any{"impersonate"}, "apiGroups": []any{""}, "resources": []any{"serviceaccounts"}, "resourceNames": []any{"reader"}},
	}
	dev := id(model.NodeIdentity, "app/serviceaccount/dev")
	jane := id(model.NodeIdentity, "user/jane")
	for name, rule := range rules {
		for _, denied := range []string{"serviceaccounts", "pods", "roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
			a := newAPI(t, escalationCluster(rule))
			a.fail(denied, http.StatusForbidden)
			s := scan(t, a)
			for _, who := range []string{dev, jane} {
				n, ok := nodeByID(s, who)
				// Only a binding names it and that was not read, or it is known
				// to be an administrator, who has nothing more to gain.
				if !ok || n.Properties[model.PropAdmin] == true {
					continue
				}
				if v, ok := n.Properties[model.PropEscalates]; ok && v == false {
					t.Errorf("%s, %s denied: %s escalates = false", name, denied, short(who))
				}
				list, ok := n.Properties[model.PropEscalation]
				if ok && fmt.Sprint(list) == "[]" {
					t.Errorf("%s, %s denied: %s has an empty list of ways", name, denied, short(who))
				}
			}
		}
	}
	// With every list read the answers are given.
	s := scan(t, newAPI(t, escalationCluster(grant("get", "", "configmaps"))))
	n := mustNode(t, s, dev)
	if got := fmt.Sprint(n.Properties[model.PropEscalates], n.Properties[model.PropEscalation]); got != "false []" {
		t.Errorf("everything read: %s", got)
	}
	// Rights that depend on no other list are answered without it.
	a := newAPI(t, escalationCluster(grant("get", "", "configmaps")))
	a.fail("serviceaccounts", http.StatusForbidden)
	a.fail("pods", http.StatusForbidden)
	n = mustNode(t, scan(t, a), jane)
	if got := fmt.Sprint(n.Properties[model.PropEscalates]); got != "false" {
		t.Errorf("nothing to depend on: %s", got)
	}
	// A list of ways never lacks one that a rule asks for and that could not be
	// looked for.
	objects := escalationCluster(grant("create", "", "serviceaccounts/token"))
	objects["roles"] = []any{roleOf("use", "app", grant("create", "", "serviceaccounts/token"), grant("get", "", "secrets"))}
	a = newAPI(t, objects)
	a.fail("serviceaccounts", http.StatusForbidden)
	a.fail("pods", http.StatusForbidden)
	n = mustNode(t, scan(t, a), jane)
	if list, ok := n.Properties[model.PropEscalation]; ok || n.Properties[model.PropEscalates] != true {
		t.Errorf("tokens not looked for: escalates %v, ways %v", n.Properties[model.PropEscalates], list)
	}
}

// A claim can be bound to a volume that is a directory of the node.
func TestClaimedHostPath(t *testing.T) {
	objects := func(path string) map[string][]any {
		claim := m{"volumes": []any{m{"name": "v", "persistentVolumeClaim": m{"claimName": "data"}}},
			"containers": []any{m{"name": "c", "image": "c:1", "volumeMounts": []any{m{"name": "v", "mountPath": "/d"}}}}}
		ephemeral := m{"volumes": []any{m{"name": "tmp", "ephemeral": m{"volumeClaimTemplate": m{}}}},
			"containers": []any{m{"name": "c", "image": "c:1", "volumeMounts": []any{m{"name": "tmp", "mountPath": "/d"}}}}}
		volume := func(claim string) m {
			return with(obj("pv-"+claim, "", nil), m{"spec": m{"hostPath": m{"path": path}, "claimRef": m{"namespace": "app", "name": claim}}})
		}
		return map[string][]any{
			"namespaces":        {obj("kube-system", "", m{"uid": testCluster}), obj("app", "", nil)},
			"pods":              {pod1("claim", "app", "", claim), pod1("own", "app", "", ephemeral), pod1("none", "app", "", nil)},
			"persistentvolumes": {volume("data"), volume("own-tmp")},
		}
	}
	for _, tt := range []struct {
		path   string
		denied bool
		want   map[string]string // k8s_host_path and k8s_sensitive_host_path
	}{
		{"/", false, map[string]string{"claim": "true true", "own": "true true", "none": "false false"}},
		{"/srv/data", false, map[string]string{"claim": "true false", "own": "true false", "none": "false false"}},
		{"/", true, map[string]string{"claim": "<nil> <nil>", "own": "<nil> <nil>", "none": "false false"}},
	} {
		a := newAPI(t, objects(tt.path))
		if tt.denied {
			a.fail("persistentvolumes", http.StatusForbidden)
		}
		s := scan(t, a)
		for name, want := range tt.want {
			n := mustNode(t, s, id(model.NodeWorkload, "app/pod/"+name))
			got := fmt.Sprint(n.Properties[model.PropKubeHostPath], " ", n.Properties[model.PropKubeSensitivePath])
			if got != want {
				t.Errorf("%s denied=%v %s: %s, want %s", tt.path, tt.denied, name, got, want)
			}
		}
	}
}
