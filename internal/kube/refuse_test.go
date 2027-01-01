package kube

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Something can refuse a pod only when it is asked about a pod being created.
func TestCanRefusePods(t *testing.T) {
	list := func(values ...string) []any {
		out := []any{}
		for _, v := range values {
			out = append(out, v)
		}
		return out
	}
	rule := func(groups, versions, operations, resources []any) m {
		return m{"apiGroups": groups, "apiVersions": versions, "operations": operations, "resources": resources}
	}
	pods := rule(list(""), list("v1"), list("CREATE"), list("pods"))
	webhook := func(r m) map[string][]any {
		return map[string][]any{"validatingwebhooks": {with(obj("w", "", nil), m{"webhooks": []any{m{"rules": []any{r}}}})}}
	}
	policy := func(r m, actions []any, named string) map[string][]any {
		return map[string][]any{
			"admissionpolicies": {with(obj("p", "", nil), m{"spec": m{"matchConstraints": m{"resourceRules": []any{r}}}})},
			"admissionbindings": {with(obj("b", "", nil), m{"spec": m{"policyName": named, "validationActions": actions}})},
		}
	}
	for _, tt := range []struct {
		name    string
		objects map[string][]any
		want    bool
	}{
		{"nothing", map[string][]any{}, false},
		{"a webhook for pods", webhook(pods), true},
		{"a webhook for everything", webhook(rule(list("*"), list("*"), list("*"), list("*"))), true},
		{"everything and every part of it", webhook(rule(list("*"), list("*"), list("*"), list("*/*"))), true},
		{"another group, every resource", webhook(rule(list("networking.istio.io"), list("*"), list("CREATE", "UPDATE"), list("*"))), false},
		{"deleting pods", webhook(rule(list(""), list("v1"), list("DELETE"), list("pods"))), false},
		{"updating pods", webhook(rule(list(""), list("v1"), list("UPDATE"), list("pods"))), false},
		{"parts of pods", webhook(rule(list(""), list("v1"), list("CREATE"), list("pods/*", "pods/exec"))), false},
		{"another version", webhook(rule(list(""), list("v2"), list("CREATE"), list("pods"))), false},
		{"a policy that denies pods", policy(pods, list("Deny"), "p"), true},
		{"a policy on config maps", policy(rule(list(""), list("v1"), list("CREATE"), list("configmaps")), list("Deny"), "p"), false},
		{"a policy that only warns", policy(pods, list("Warn", "Audit"), "p"), false},
		{"a binding to a policy that is not there", policy(pods, list("Deny"), "gone"), false},
	} {
		s := scan(t, newAPI(t, tt.objects))
		n := mustNode(t, s, "cluster:kubernetes:"+testCluster)
		if got := fmt.Sprint(n.Properties[model.PropKubeAdmission]); got != fmt.Sprint(tt.want) {
			t.Errorf("%s: %s", tt.name, got)
		}
	}

	// A binding that denies, without the list of policies, leaves it open.
	a := newAPI(t, policy(pods, list("Deny"), "p"))
	a.fail("admissionpolicies", http.StatusForbidden)
	n := mustNode(t, scan(t, a), "cluster:kubernetes:"+testCluster)
	if v, ok := n.Properties[model.PropKubeAdmission]; ok {
		t.Errorf("policies not read: %v", v)
	}

	// An older cluster serves policies at v1beta1.
	objects := policy(pods, list("Deny"), "p")
	a = newAPI(t, map[string][]any{"admissionpolicies-v1beta1": objects["admissionpolicies"], "admissionbindings-v1beta1": objects["admissionbindings"]})
	a.fail("admissionpolicies", http.StatusNotFound)
	a.fail("admissionbindings", http.StatusNotFound)
	n = mustNode(t, scan(t, a), "cluster:kubernetes:"+testCluster)
	if n.Properties[model.PropKubeAdmission] != true {
		t.Errorf("v1beta1: %v", n.Properties[model.PropKubeAdmission])
	}
}
