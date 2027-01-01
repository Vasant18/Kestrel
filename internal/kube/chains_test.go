package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

func namedGrant(verb, resource string, names ...any) m {
	return m{"verbs": []any{verb}, "apiGroups": []any{""}, "resources": []any{resource}, "resourceNames": names}
}

// identitySays is what a test expects of an identity.
func identitySays(t *testing.T, s *model.Scan, who, want, assume string) {
	t.Helper()
	n := mustNode(t, s, id(model.NodeIdentity, who))
	got := fmt.Sprint(n.Properties[model.PropAdmin], " ", n.Properties[model.PropEscalates], " ", n.Properties[model.PropEscalation])
	if got != want {
		t.Errorf("%s: admin, escalates and ways %s, want %s", who, got, want)
	}
	if to := targets(s, n.ID, model.EdgeCanAssume); to != assume {
		t.Errorf("%s becomes %q, want %q", who, to, assume)
	}
}

// Whoever can become an account that can become a stronger one escalates too,
// however many steps that takes.
func TestEscalationChain(t *testing.T) {
	execIn := func(namespace string) m { return grant("create", "", "pods/exec") }
	objects := map[string][]any{
		"namespaces": {obj("kube-system", "", m{"uid": testCluster}), obj("a", "", nil), obj("b", "", nil), obj("c", "", nil), obj("ops", "", nil)},
		// The names put each account before the one it goes through, so that one
		// pass in order of name can not find the chain.
		"serviceaccounts": {obj("boss", "ops", nil), obj("z-deployer", "c", nil), obj("y-middle", "b", nil), obj("a-intern", "a", nil)},
		"pods": {pod1("boss", "ops", "boss", nil), pod1("deployer", "c", "z-deployer", nil),
			pod1("middle", "b", "y-middle", nil), pod1("intern", "a", "a-intern", nil)},
		"clusterroles": {clusterRole("cluster-admin", nil, grant("*", "*", "*"))},
		"roles": {
			roleOf("to-boss", "ops", grant("create", "", "pods")),
			roleOf("to-deployer", "c", execIn("c")),
			roleOf("to-middle", "b", execIn("b")),
		},
		"clusterrolebindings": {bindCluster("boss", "cluster-admin", sa("ops", "boss"))},
		"rolebindings": {
			bindRole("to-boss", "ops", sa("c", "z-deployer")),
			bindRole("to-deployer", "c", sa("b", "y-middle")),
			bindRole("to-middle", "b", sa("a", "a-intern")),
		},
	}
	s := scan(t, newAPI(t, objects))
	identitySays(t, s, "c/serviceaccount/z-deployer", "false true [create-pods]", "identity:ops/serviceaccount/boss")
	identitySays(t, s, "b/serviceaccount/y-middle", "false true [pods-exec]", "identity:c/serviceaccount/z-deployer")
	identitySays(t, s, "a/serviceaccount/a-intern", "false true [pods-exec]", "identity:b/serviceaccount/y-middle")

	// Two that reach each other, and nothing stronger, come to an end.
	objects["roles"] = []any{roleOf("to-deployer", "c", execIn("c")), roleOf("to-middle", "b", execIn("b"))}
	objects["rolebindings"] = []any{bindRole("to-deployer", "c", sa("b", "y-middle")), bindRole("to-middle", "b", sa("c", "z-deployer"))}
	s = scan(t, newAPI(t, objects))
	identitySays(t, s, "c/serviceaccount/z-deployer", "false false []", "")
	identitySays(t, s, "b/serviceaccount/y-middle", "false false []", "")
}

func TestImpersonateByName(t *testing.T) {
	objects := map[string][]any{
		"namespaces": {obj("kube-system", "", m{"uid": testCluster}), obj("app", "", nil)},
		"serviceaccounts": {obj("masters", "app", nil), obj("to-user", "app", nil), obj("to-account", "app", nil),
			obj("to-account-as-user", "app", nil), obj("to-reader", "app", nil), obj("to-nobody", "app", nil),
			obj("boss", "app", nil), obj("reader", "app", nil)},
		"clusterroles": {
			clusterRole("cluster-admin", nil, grant("*", "*", "*")),
			clusterRole("secrets", nil, grant("get", "", "secrets")),
			clusterRole("masters", nil, namedGrant("impersonate", "groups", "system:masters")),
			clusterRole("to-user", nil, namedGrant("impersonate", "users", "jane")),
			clusterRole("to-account", nil, namedGrant("impersonate", "serviceaccounts", "boss")),
			clusterRole("to-account-as-user", nil, namedGrant("impersonate", "users", "system:serviceaccount:app:boss")),
			clusterRole("to-reader", nil, namedGrant("impersonate", "serviceaccounts", "reader")),
			clusterRole("to-nobody", nil, namedGrant("impersonate", "users", "nobody"), namedGrant("impersonate", "groups", "devs")),
		},
		"clusterrolebindings": {
			bindCluster("admins", "cluster-admin", m{"kind": "Group", "name": "system:masters"}, m{"kind": "User", "name": "jane"}, sa("app", "boss")),
			bindCluster("masters", "masters", sa("app", "masters")),
			bindCluster("to-user", "to-user", sa("app", "to-user")),
			bindCluster("to-account", "to-account", sa("app", "to-account")),
			bindCluster("to-account-as-user", "to-account-as-user", sa("app", "to-account-as-user")),
			bindCluster("to-reader", "to-reader", sa("app", "to-reader")),
			bindCluster("to-nobody", "to-nobody", sa("app", "to-nobody")),
			bindCluster("readers", "secrets", sa("app", "reader")),
		},
	}
	s := scan(t, newAPI(t, objects))
	// Who can act as an administrator is one, and has nothing more to gain.
	identitySays(t, s, "app/serviceaccount/masters", "true false []", "identity:group/system:masters")
	identitySays(t, s, "app/serviceaccount/to-user", "true false []", "identity:user/jane")
	identitySays(t, s, "app/serviceaccount/to-account", "true false []", "identity:app/serviceaccount/boss")
	identitySays(t, s, "app/serviceaccount/to-account-as-user", "true false []", "identity:app/serviceaccount/boss")
	identitySays(t, s, "app/serviceaccount/to-reader", "false true [impersonate]", "identity:app/serviceaccount/reader")
	identitySays(t, s, "app/serviceaccount/to-nobody", "false false []", "")
	for _, name := range []string{"masters", "to-user"} {
		who := id(model.NodeIdentity, "app/serviceaccount/"+name)
		if got := targets(s, who, model.EdgeControls); !strings.HasPrefix(got, "cluster:") {
			t.Errorf("%s controls %q", name, got)
		}
	}
}

// A known administrator has nothing more to gain.
func TestAdministratorDoesNotEscalate(t *testing.T) {
	s := scan(t, newAPI(t, map[string][]any{
		"serviceaccounts":     {obj("boss", "kube-system", nil)},
		"clusterroles":        {clusterRole("cluster-admin", nil, grant("*", "*", "*"))},
		"clusterrolebindings": {bindCluster("admins", "cluster-admin", sa("kube-system", "boss"))},
	}))
	n := mustNode(t, s, id(model.NodeIdentity, "kube-system/serviceaccount/boss"))
	got := fmt.Sprint(n.Properties[model.PropAdmin], n.Properties[model.PropEscalates], n.Properties[model.PropEscalation], n.Properties[model.PropKubeWildcard])
	if got != "true false [] true" {
		t.Errorf("admin, escalates, ways, wildcard: %s", got)
	}
}

// Running a program in a pod gives whatever identity the pod holds, an identity
// of a cloud without any token of the cluster too.
func TestExecIntoCloudIdentity(t *testing.T) {
	token := func(audience string) m {
		return m{"automountServiceAccountToken": false, "volumes": []any{m{"name": "t", "projected": m{"sources": []any{m{"serviceAccountToken": m{"audience": audience, "path": "t"}}}}}}}
	}
	for _, tt := range []struct {
		name, annotation, audience string
		reached                    bool
	}{
		{"a role named by the account", "arn:aws:iam::111122223333:role/r", "sts.amazonaws.com", true},
		{"pod identity, no annotation", "", "pods.eks.amazonaws.com", true},
		{"a token for Azure", "", "api://AzureADTokenExchange", true},
		{"an annotation and no token at all", "arn:aws:iam::111122223333:role/r", "", true},
		{"a token for Google", "", "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k", true},
		{"a token for Google, short form", "", "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k", true},
		{"a token for a workload pool", "", "demo.svc.id.goog", true},
		{"a token for something inside the cluster", "", "istio-ca", false},
		{"a name that only looks like AWS", "", "sts.amazonaws.com.example.com", false},
		{"nothing", "", "", false},
	} {
		account := obj("s3", "app", nil)
		if tt.annotation != "" {
			account = obj("s3", "app", m{"annotations": m{"eks.amazonaws.com/role-arn": tt.annotation}})
		}
		spec := m{"automountServiceAccountToken": false}
		if tt.audience != "" {
			spec = token(tt.audience)
		}
		s := scan(t, newAPI(t, map[string][]any{
			"namespaces":      {obj("kube-system", "", m{"uid": testCluster}), obj("app", "", nil)},
			"serviceaccounts": {account, obj("dev", "app", nil)},
			"pods":            {pod1("w", "app", "s3", spec), pod1("d", "app", "dev", nil)},
			"roles":           {roleOf("exec", "app", grant("create", "", "pods/exec"))},
			"rolebindings":    {bindRole("exec", "app", sa("app", "dev"))},
		}))
		want, assume := "false false []", ""
		if tt.reached {
			want, assume = "false true [pods-exec]", "identity:app/serviceaccount/s3"
		}
		t.Run(tt.name, func(t *testing.T) { identitySays(t, s, "app/serviceaccount/dev", want, assume) })
	}
}

// An administrator is reported as one, and not again as able to escalate.
func TestAdministratorIsSaidOnce(t *testing.T) {
	objects := map[string][]any{
		"namespaces":          {obj("kube-system", "", m{"uid": testCluster}), obj("app", "", nil)},
		"serviceaccounts":     {obj("web", "app", nil)},
		"pods":                {pod1("web", "app", "web", nil)},
		"services":            {with(obj("web", "app", nil), m{"spec": m{"type": "NodePort", "selector": m{"app": "web"}, "ports": []any{m{"port": 80, "nodePort": 30080}}}})},
		"clusterroles":        {clusterRole("cluster-admin", nil, grant("*", "*", "*"))},
		"clusterrolebindings": {bindCluster("admins", "cluster-admin", sa("app", "web"))},
	}
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	s := scan(t, newAPI(t, objects))
	_, evaluation := graph.Judge([]model.Scan{*s}, set, s.TakenAt)
	var found []string
	for _, f := range evaluation.Findings {
		if strings.HasPrefix(f.RuleID, "KUBE-RBAC-") || strings.HasPrefix(f.RuleID, "PATH-") {
			found = append(found, f.RuleID)
		}
	}
	slices.Sort(found)
	if got := strings.Join(found, " "); got != "KUBE-RBAC-001 PATH-004" {
		t.Errorf("findings %q", got)
	}
}
