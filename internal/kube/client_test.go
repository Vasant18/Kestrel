package kube

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// gatewayCluster is a route from one namespace to a service of another, which a
// reference grant allows. served names the operation each list answers under.
func gatewayCluster(served map[string]string) map[string][]any {
	objects := map[string][]any{
		"namespaces": {obj("kube-system", "", m{"uid": testCluster}), obj("edge", "", nil), obj("shop", "", nil)},
		"pods":       {with(obj("web", "shop", m{"labels": m{"app": "web"}}), m{"spec": m{"containers": []any{m{"name": "c", "image": "c:1"}}}, "status": m{"phase": "Running"}})},
		"services":   {with(obj("web", "shop", nil), m{"spec": m{"selector": m{"app": "web"}, "ports": []any{m{"port": 80}}}})},
	}
	gateway := with(obj("gw", "edge", nil), m{"spec": m{"listeners": []any{m{"port": 443, "protocol": "HTTPS"}}},
		"status": m{"addresses": []any{m{"value": "203.0.113.9"}}}})
	objects[served["gateways"]] = []any{gateway}
	for _, kind := range []string{"httproutes", "tlsroutes", "tcproutes", "udproutes", "grpcroutes"} {
		if op := served[kind]; op != "" {
			objects[op] = []any{with(obj("r", "edge", nil), m{"spec": m{"parentRefs": []any{m{"name": "gw"}},
				"rules": []any{m{"backendRefs": []any{m{"name": "web", "namespace": "shop"}}}}}})}
			kindName := map[string]string{"httproutes": "HTTPRoute", "tlsroutes": "TLSRoute", "tcproutes": "TCPRoute", "udproutes": "UDPRoute", "grpcroutes": "GRPCRoute"}[kind]
			objects[served["referencegrants"]] = []any{with(obj("g", "shop", nil), m{"spec": m{
				"from": []any{m{"group": gatewayGroup, "kind": kindName, "namespace": "edge"}},
				"to":   []any{m{"group": "", "kind": "Service"}}}})}
		}
	}
	return objects
}

// A cluster serves parts of the Gateway API only at older versions, and answers
// 404 for the others. That is not the same as having none.
func TestOlderGatewayVersions(t *testing.T) {
	for _, tt := range []struct {
		name   string
		served map[string]string
	}{
		{"current", map[string]string{"gateways": "gateways", "httproutes": "httproutes", "referencegrants": "referencegrants"}},
		{"beta", map[string]string{"gateways": "gateways-v1beta1", "httproutes": "httproutes-v1beta1", "referencegrants": "referencegrants-v1beta1"}},
		{"old grant", map[string]string{"gateways": "gateways", "httproutes": "httproutes", "referencegrants": "referencegrants-v1alpha2"}},
		{"tls", map[string]string{"gateways": "gateways", "tlsroutes": "tlsroutes-v1alpha3", "referencegrants": "referencegrants-v1beta1"}},
		{"tls, older", map[string]string{"gateways": "gateways", "tlsroutes": "tlsroutes-v1alpha2", "referencegrants": "referencegrants-v1beta1"}},
		{"tcp", map[string]string{"gateways": "gateways", "tcproutes": "tcproutes-v1alpha2", "referencegrants": "referencegrants-v1beta1"}},
		{"udp", map[string]string{"gateways": "gateways", "udproutes": "udproutes-v1alpha2", "referencegrants": "referencegrants-v1beta1"}},
		{"grpc", map[string]string{"gateways": "gateways", "grpcroutes": "grpcroutes-v1alpha2", "referencegrants": "referencegrants-v1beta1"}},
	} {
		a := newAPI(t, gatewayCluster(tt.served))
		// Every version of the API that is not served answers 404.
		for _, o := range operations {
			if o.group != gatewayGroup {
				continue
			}
			kind, _, _ := strings.Cut(o.name, "-")
			if tt.served[kind] != o.name {
				a.fail(o.name, http.StatusNotFound)
			}
		}
		s := scan(t, a)
		n := mustNode(t, s, id(model.NodeWorkload, "shop/pod/web"))
		if got := fmt.Sprint(s.Complete, n.Properties[model.PropExposed]); got != "true true" {
			t.Errorf("%s: complete and exposed %s: %q", tt.name, got, s.Warnings)
		}
	}

	// Without the API at any version there is nothing of the kind.
	a := newAPI(t, gatewayCluster(map[string]string{"gateways": "gateways"}))
	for _, o := range operations {
		if o.group == gatewayGroup {
			a.fail(o.name, http.StatusNotFound)
		}
	}
	s := scan(t, a)
	n := mustNode(t, s, id(model.NodeWorkload, "shop/pod/web"))
	if got := fmt.Sprint(s.Complete, n.Properties[model.PropExposed]); got != "true false" {
		t.Errorf("no gateway API: %s: %q", got, s.Warnings)
	}

	// An older version that is refused is a gap, not "none".
	a = newAPI(t, gatewayCluster(map[string]string{"gateways": "gateways"}))
	a.fail("referencegrants", http.StatusNotFound)
	a.fail("referencegrants-v1beta1", http.StatusForbidden)
	s = scan(t, a)
	if s.Complete || !strings.Contains(strings.Join(s.Warnings, "\n"), "list referencegrants.gateway.networking.k8s.io was denied") {
		t.Errorf("refused: %q", s.Warnings)
	}
}

// An answer that is not a list is a failure, not an empty list.
func TestAnswerThatIsNoList(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		ok         bool
	}{
		{"an error object", `{"message":"upstream unavailable"}`, false},
		{"nothing", `{}`, false},
		{"one object", `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"x"}}`, false},
		{"items without a kind", `{"items":[]}`, false},
		{"items of one object", `{"kind":"Pod","apiVersion":"v1","items":[]}`, false},
		{"a list without items", `{"kind":"PodList","apiVersion":"v1","metadata":{}}`, false},
		{"items that are no list", `{"kind":"PodList","apiVersion":"v1","items":"x"}`, false},
		{"not an object", `[]`, false},
		{"an empty list", `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[]}`, true},
		// An empty slice of a Go server is written as null.
		{"null items", `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":null}`, true},
	} {
		a := newAPI(t, nil)
		a.extra["pods"] = func(w httpWriter, _ *httpRequest) bool {
			fmt.Fprint(w, tt.body)
			return true
		}
		s := scan(t, a)
		if s.Complete != tt.ok || !tt.ok && !strings.Contains(strings.Join(s.Warnings, "\n"), "pods") {
			t.Errorf("%s: complete %v %q", tt.name, s.Complete, s.Warnings)
		}
	}
}
