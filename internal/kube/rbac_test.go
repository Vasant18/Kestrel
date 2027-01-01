package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func r(verbs, groups, resources string, names ...string) policyRule {
	split := func(s string) []string { return strings.Split(s, ",") }
	return policyRule{Verbs: split(verbs), Groups: split(groups), Resources: split(resources), Names: names}
}

func TestAbilities(t *testing.T) {
	const rbac, core = rbacGroup, ""
	cluster := func(rules ...policyRule) *grants { return &grants{everywhere: rules, in: map[string][]policyRule{}} }
	inNS := func(rules ...policyRule) *grants { return &grants{in: map[string][]policyRule{"a": rules}} }
	tests := []struct {
		name    string
		g       *grants
		admin   bool
		methods string
	}{
		{"nothing", cluster(), false, ""},
		{"read pods", cluster(r("get,list", core, "pods")), false, ""},
		{"everything", cluster(r("*", "*", "*")), true, "wildcard"},
		{"everything in a namespace", inNS(r("*", "*", "*")), false, "wildcard bind escalate impersonate read-secrets"},
		{"every verb on the core group", cluster(r("*", core, "*")), true, "impersonate read-secrets nodes-proxy persistentvolume-create"},
		{"secrets", cluster(r("get", core, "secrets")), false, "read-secrets"},
		{"secrets of a namespace", inNS(r("watch", core, "secrets")), false, "read-secrets"},
		{"one secret by name", cluster(r("get", core, "secrets", "x")), false, ""},
		{"secrets of another group", cluster(r("get", "example.com", "secrets")), false, ""},
		{"bind", cluster(r("bind", rbac, "clusterroles")), false, "bind"},
		{"bind one harmless role", cluster(r("bind", rbac, "clusterroles", "view"), r("create", rbac, "clusterrolebindings")), false, ""},
		{"bind and give", cluster(r("bind", rbac, "clusterroles"), r("create", rbac, "clusterrolebindings")), true, "bind"},
		{"bind cluster-admin and give", cluster(r("bind", rbac, "clusterroles", "cluster-admin"), r("create", rbac, "clusterrolebindings")), true, ""},
		{"bind in a namespace", inNS(r("bind", rbac, "clusterroles"), r("create", rbac, "rolebindings")), false, "bind"},
		{"escalate", cluster(r("escalate", rbac, "roles")), false, "escalate"},
		{"impersonate users", cluster(r("impersonate", core, "users")), true, "impersonate"},
		{"impersonate groups", cluster(r("impersonate", core, "groups")), true, "impersonate"},
		{"impersonate one group", cluster(r("impersonate", core, "groups", "devs")), false, ""},
		// The one group that needs no binding to be all-powerful.
		{"impersonate system:masters", cluster(r("impersonate", core, "groups", "system:masters")), true, ""},
		{"impersonate accounts", cluster(r("impersonate", core, "serviceaccounts")), false, "impersonate"},
		{"nodes proxy", cluster(r("get", core, "nodes/proxy")), false, "nodes-proxy"},
		{"nodes proxy in a namespace", inNS(r("get", core, "nodes/proxy")), false, ""},
		{"all subresources of nodes", cluster(r("get", core, "*/proxy")), false, "nodes-proxy"},
		{"webhooks", cluster(r("patch", admitGroup, "mutatingwebhookconfigurations")), false, "webhook-write"},
		{"certificates", cluster(r("create", "certificates.k8s.io", "certificatesigningrequests"), r("update", "certificates.k8s.io", "certificatesigningrequests/approval")), false, "csr-approve"},
		{"asking for a certificate only", cluster(r("create", "certificates.k8s.io", "certificatesigningrequests")), false, ""},
		{"volumes", cluster(r("create", core, "persistentvolumes")), false, "persistentvolume-create"},
	}
	for _, tt := range tests {
		got := judge(tt.g, false)
		if got.admin != tt.admin || strings.Join(got.methods, " ") != tt.methods {
			t.Errorf("%s: admin %v, methods %q", tt.name, got.admin, strings.Join(got.methods, " "))
		}
	}
	if !judge(cluster(), true).admin {
		t.Error("system:masters is not judged by any rule")
	}

	pods := judge(inNS(r("create", "apps", "deployments")), false)
	if !pods.pods.holds("a") || pods.pods.holds("b") || pods.pods.cluster {
		t.Errorf("pods %+v", pods.pods)
	}
	if judge(cluster(r("update", core, "pods")), false).pods.any() {
		t.Error("updating a pod is not creating one")
	}
}

func clusterRole(name string, labels m, rules ...m) m {
	list := []any{}
	for _, rule := range rules {
		list = append(list, rule)
	}
	return with(obj(name, "", m{"labels": labels}), m{"rules": list})
}

func grant(verb, group, resource string) m {
	return m{"verbs": []any{verb}, "apiGroups": []any{group}, "resources": []any{resource}}
}

func bindCluster(name, role string, subjects ...m) m {
	list := []any{}
	for _, s := range subjects {
		list = append(list, s)
	}
	return with(obj(name, "", nil), m{"roleRef": m{"kind": "ClusterRole", "name": role}, "subjects": list})
}

func sa(namespace, name string) m {
	return m{"kind": "ServiceAccount", "namespace": namespace, "name": name}
}

func TestAccessEdges(t *testing.T) {
	aggregated := with(obj("monitoring", "", nil), m{"aggregationRule": m{"clusterRoleSelectors": []any{m{"matchLabels": m{"to": "monitoring"}}}}})
	running := func(name, account string) m {
		return with(obj(name, "a", nil), m{"spec": m{"serviceAccountName": account, "containers": []any{m{"name": "c", "image": "c"}}}, "status": m{"phase": "Running"}})
	}
	a := newAPI(t, map[string][]any{
		"namespaces": {obj("kube-system", "", m{"uid": testCluster}), obj("a", "", nil), obj("b", "", nil)},
		"serviceaccounts": {
			obj("creator", "a", nil), obj("strong", "a", nil), obj("weak", "a", nil), obj("other", "b", nil),
			obj("impostor", "a", nil), obj("aggregate", "a", nil), obj("execer", "a", nil), obj("minter", "a", nil),
		},
		"pods": {running("p1", "creator"), running("p2", "strong")},
		"clusterroles": {
			clusterRole("secret-reader", m{"to": "monitoring"}, grant("get", "", "secrets")), aggregated,
			clusterRole("pod-creator", nil, grant("create", "", "pods")),
			clusterRole("impostor", nil, grant("impersonate", "", "serviceaccounts")),
			clusterRole("execer", nil, grant("create", "", "pods/exec")),
			clusterRole("discovery", nil, grant("get", "", "configmaps")),
		},
		"roles": {with(obj("minter", "a", nil), m{"rules": []any{m{"verbs": []any{"create"}, "apiGroups": []any{""}, "resources": []any{"serviceaccounts/token"}, "resourceNames": []any{"strong"}}}})},
		"rolebindings": {
			with(obj("creator", "a", nil), m{"roleRef": m{"kind": "ClusterRole", "name": "pod-creator"}, "subjects": []any{m{"kind": "ServiceAccount", "name": "creator"}}}),
			with(obj("strong", "a", nil), m{"roleRef": m{"kind": "ClusterRole", "name": "secret-reader"}, "subjects": []any{sa("a", "strong")}}),
			with(obj("execer", "a", nil), m{"roleRef": m{"kind": "ClusterRole", "name": "execer"}, "subjects": []any{sa("a", "execer")}}),
			with(obj("minter", "a", nil), m{"roleRef": m{"kind": "Role", "name": "minter"}, "subjects": []any{sa("a", "minter")}}),
		},
		"clusterrolebindings": {
			bindCluster("impostor", "impostor", sa("a", "impostor")),
			bindCluster("aggregate", "monitoring", m{"kind": "User", "name": "system:serviceaccount:a:aggregate"}),
			// The bindings every cluster has do not count as granted.
			bindCluster("system:discovery", "system:discovery", m{"kind": "Group", "name": "system:authenticated"}, m{"kind": "Group", "name": "system:unauthenticated"}),
			bindCluster("anonymous", "discovery", m{"kind": "User", "name": "system:anonymous"}),
			bindCluster("people", "secret-reader", m{"kind": "User", "name": "jane@example.com"}, m{"kind": "Group", "name": "devs"}),
		},
	})
	s := scan(t, a)
	account := func(name string) string { return id(model.NodeIdentity, "a/serviceaccount/"+name) }
	for _, tt := range []struct {
		from, assume, read, methods string
	}{
		// Every account of the namespace that is worth becoming.
		// Those that have a way up themselves are worth becoming too.
		{account("creator"), "identity:a/serviceaccount/aggregate identity:a/serviceaccount/execer identity:a/serviceaccount/impostor identity:a/serviceaccount/minter identity:a/serviceaccount/strong", "", "create-pods"},
		{account("execer"), "identity:a/serviceaccount/creator identity:a/serviceaccount/strong", "", "pods-exec"},
		{account("minter"), "identity:a/serviceaccount/strong", "", "token-create"},
		// Impersonating reaches accounts that have something to gain.
		{account("impostor"), "identity:a/serviceaccount/aggregate identity:a/serviceaccount/creator identity:a/serviceaccount/execer identity:a/serviceaccount/minter identity:a/serviceaccount/strong", "", "impersonate"},
		// Nothing runs as it, but the impostor can become it.
		{account("aggregate"), "", "secret_store:a/secrets secret_store:b/secrets secret_store:kube-system/secrets", "read-secrets"},
		{account("strong"), "", "secret_store:a/secrets", "read-secrets"},
		{account("weak"), "", "", ""},
		{id(model.NodeIdentity, "user/jane@example.com"), "", "secret_store:a/secrets secret_store:b/secrets secret_store:kube-system/secrets", "read-secrets"},
		{id(model.NodeIdentity, "group/devs"), "", "secret_store:a/secrets secret_store:b/secrets secret_store:kube-system/secrets", "read-secrets"},
	} {
		if got := targets(s, tt.from, model.EdgeCanAssume); got != tt.assume {
			t.Errorf("%s becomes %q", short(tt.from), got)
		}
		if got := targets(s, tt.from, model.EdgeCanRead); got != tt.read {
			t.Errorf("%s reads %q", short(tt.from), got)
		}
		n := mustNode(t, s, tt.from)
		if got := strings.Join(model.Strings(n.Properties, model.PropEscalation), " "); got != tt.methods {
			t.Errorf("%s: %q, want %q", short(tt.from), got, tt.methods)
		}
	}
	for _, tt := range []struct {
		node, kind string
		granted    bool
	}{
		{"user/system:anonymous", model.IdentityEveryone, true},
		{"group/system:unauthenticated", model.IdentityEveryone, false},
		{"group/system:authenticated", model.IdentityAnySignedIn, false},
		{"user/jane@example.com", model.IdentityUser, true},
		{"group/devs", model.IdentityGroup, true},
		{"a/serviceaccount/weak", model.IdentityServiceAccount, false},
	} {
		n := mustNode(t, s, id(model.NodeIdentity, tt.node))
		if got := fmt.Sprint(n.Properties[model.PropIdentityKind], n.Properties[model.PropKubeGrants]); got != fmt.Sprint(tt.kind, tt.granted) {
			t.Errorf("%s: %s", tt.node, got)
		}
	}
}

func TestManyNamespaces(t *testing.T) {
	namespaces := []any{obj("kube-system", "", m{"uid": testCluster})}
	for i := range maxStoreEdges + 1 {
		namespaces = append(namespaces, obj("n"+itoa(i), "", nil))
	}
	a := newAPI(t, map[string][]any{
		"namespaces":          namespaces,
		"clusterroles":        {clusterRole("secret-reader", nil, grant("list", "", "secrets"))},
		"clusterrolebindings": {bindCluster("people", "secret-reader", m{"kind": "Group", "name": "ops"})},
	})
	s := scan(t, a)
	got := edges(s, id(model.NodeIdentity, "group/ops"), model.EdgeCanRead)
	if len(got) != 1 || got[0].To != "cluster:kubernetes:"+testCluster || got[0].Properties[model.PropAllOf] != string(model.NodeSecretStore) {
		t.Errorf("%d edges %v", len(got), got[:min(len(got), 3)])
	}
}

func TestAggregationLoop(t *testing.T) {
	loop := func(name, selects, label string) role {
		var out role
		out.Metadata = meta{Name: name, Labels: map[string]string{"l": label}}
		out.Rules = []policyRule{r("get", "", name)}
		out.Aggregation = &struct {
			Selectors []labelSelector `json:"clusterRoleSelectors"`
		}{[]labelSelector{{Labels: map[string]string{"l": selects}}}}
		return out
	}
	got := aggregate([]role{loop("a", "y", "x"), loop("b", "x", "y")})
	var resources []string
	for _, rule := range got["a"] {
		resources = append(resources, rule.Resources...)
	}
	slices.Sort(resources)
	if strings.Join(resources, " ") != "a b" {
		t.Errorf("%v", resources)
	}
}
