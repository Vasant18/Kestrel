package kube

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func deployment(namespace, name string) m {
	return with(obj(name, namespace, nil), m{"spec": m{"template": template(m{"app": name}, m{"containers": []any{m{"name": "c", "image": "c:1"}}})}})
}

func svc(namespace, name, kind string, fields m, annotations m, status ...m) m {
	spec := m{"type": kind, "selector": m{"app": "web"}, "ports": []any{m{"port": 80, "nodePort": 31000}}}
	for k, v := range fields {
		spec[k] = v
	}
	list := []any{}
	for _, s := range status {
		list = append(list, s)
	}
	return with(obj(name, namespace, m{"annotations": annotations}), m{"spec": spec, "status": m{"loadBalancer": m{"ingress": list}}})
}

func TestExposure(t *testing.T) {
	gw := func(from string, addresses ...string) m {
		listener := m{"name": "http", "port": 80, "protocol": "HTTP"}
		if from != "" {
			listener["allowedRoutes"] = m{"namespaces": m{"from": from}}
		}
		list := []any{}
		for _, a := range addresses {
			list = append(list, m{"value": a})
		}
		return with(obj("gw", "infra", nil), m{"spec": m{"listeners": []any{listener}}, "status": m{"addresses": list}})
	}
	httpRoute := func(namespace string, backend m) m {
		return with(obj("r", namespace, nil), m{"spec": m{
			"parentRefs": []any{m{"name": "gw", "namespace": "infra"}},
			"rules":      []any{m{"backendRefs": []any{backend}}},
		}})
	}
	ingressOf := func(annotations m, spec m, addresses ...m) m {
		list := []any{}
		for _, a := range addresses {
			list = append(list, a)
		}
		base := m{"defaultBackend": m{"service": m{"name": "web"}}}
		for k, v := range spec {
			base[k] = v
		}
		return with(obj("in", "a", m{"annotations": annotations}), m{"spec": base, "status": m{"loadBalancer": m{"ingress": list}}})
	}
	clusterIP := svc("a", "web", "ClusterIP", nil, nil)
	public, private := m{"ip": "203.0.113.9"}, m{"ip": "10.1.2.3"}

	// direct is the edge from the internet to the workload, through the edge to
	// a balancer that leads to it.
	tests := []struct {
		name            string
		objects         map[string][]any
		exposed         bool
		direct, through string
	}{
		{"cluster ip", map[string][]any{"services": {clusterIP}}, false, "", ""},
		{"node port", map[string][]any{"services": {svc("a", "web", "NodePort", nil, nil)}}, true, "network [tcp/31000]", ""},
		{"another namespace", map[string][]any{"services": {svc("b", "web", "NodePort", nil, nil)}}, false, "", ""},
		{"another selector", map[string][]any{"services": {svc("a", "web", "NodePort", m{"selector": m{"app": "no"}}, nil)}}, false, "", ""},
		{"public balancer", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, nil, public)}}, true, "", "internet [tcp/80]"},
		{"balancer with a name", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, nil, m{"hostname": "x.elb.amazonaws.com"})}}, true, "", "internet [tcp/80]"},
		{"private balancer", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, nil, private)}}, true, "", "network [tcp/80]"},
		{"balancer without an address yet", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, nil)}}, true, "network [tcp/31000]", ""},
		{"internal balancer, aws", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, m{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}, public)}}, false, "", ""},
		{"internal balancer, azure", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, m{"service.beta.kubernetes.io/azure-load-balancer-internal": "true"}, private)}}, false, "", ""},
		{"internal balancer, google", map[string][]any{"services": {svc("a", "web", "LoadBalancer", nil, m{"networking.gke.io/load-balancer-type": "Internal"}, private)}}, false, "", ""},
		{"listed addresses only", map[string][]any{"services": {svc("a", "web", "LoadBalancer", m{"loadBalancerSourceRanges": []any{"192.0.2.0/24"}}, nil, public)}}, false, "", ""},
		{"a range that is everything", map[string][]any{"services": {svc("a", "web", "LoadBalancer", m{"loadBalancerSourceRanges": []any{"0.0.0.0/0"}}, nil, public)}}, true, "", "internet [tcp/80]"},
		{"external address", map[string][]any{"services": {svc("a", "web", "ClusterIP", m{"externalIPs": []any{"203.0.113.7"}}, nil)}}, true, "internet [tcp/80]", ""},
		{"ingress", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(nil, nil, public)}}, true, "", "internet [tcp/80]"},
		{"ingress with tls", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(nil, m{"tls": []any{m{}}}, public)}}, true, "", "internet [tcp/443 tcp/80]"},
		{"ingress path", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(nil, m{"defaultBackend": nil, "rules": []any{m{"http": m{"paths": []any{m{"backend": m{"service": m{"name": "web"}}}}}}}}, private)}}, true, "", "network [tcp/80]"},
		{"ingress to nothing", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(nil, m{"defaultBackend": m{"service": m{"name": "no"}}}, public)}}, false, "", ""},
		{"internal aws ingress", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(nil, m{"ingressClassName": "alb"}, m{"hostname": "x.elb.amazonaws.com"})}}, false, "", ""},
		{"public aws ingress", map[string][]any{"services": {clusterIP}, "ingresses": {ingressOf(m{"alb.ingress.kubernetes.io/scheme": "internet-facing"}, m{"ingressClassName": "alb"}, public)}}, true, "", "internet [tcp/80]"},
		{"gateway", map[string][]any{"services": {clusterIP}, "gateways": {gw("All", "203.0.113.2")}, "httproutes": {httpRoute("infra", m{"name": "web", "namespace": "a"})},
			"referencegrants": {with(obj("g", "a", nil), m{"spec": m{"from": []any{m{"group": gatewayGroup, "kind": "HTTPRoute", "namespace": "infra"}}, "to": []any{m{"group": "", "kind": "Service"}}}})}},
			true, "", "internet [tcp/80]"},
		{"a route without a grant", map[string][]any{"services": {clusterIP}, "gateways": {gw("All", "203.0.113.2")}, "httproutes": {httpRoute("infra", m{"name": "web", "namespace": "a"})}}, false, "", ""},
		{"a route the gateway does not take", map[string][]any{"services": {clusterIP}, "gateways": {gw("", "203.0.113.2")}, "httproutes": {httpRoute("a", m{"name": "web"})}}, false, "", ""},
		{"a route from the service's namespace", map[string][]any{"services": {clusterIP}, "gateways": {gw("All")}, "httproutes": {httpRoute("a", m{"name": "web"})}}, true, "", "network [tcp/80]"},
		{"no selector, endpoints name the pod", map[string][]any{
			"services":       {svc("a", "web", "NodePort", m{"selector": nil}, nil)},
			"pods":           {with(obj("p", "a", m{"ownerReferences": owned("Deployment", "web")}), m{"spec": m{"containers": []any{m{"name": "c", "image": "c:1"}}}, "status": m{"phase": "Running"}})},
			"endpointslices": {with(obj("web-1", "a", m{"labels": m{"kubernetes.io/service-name": "web"}}), m{"endpoints": []any{m{"targetRef": m{"kind": "Pod", "name": "p"}}}})},
		}, true, "network [tcp/31000]", ""},
	}
	workload := id(model.NodeWorkload, "a/deployment/web")
	for _, tt := range tests {
		tt.objects["namespaces"] = []any{obj("kube-system", "", m{"uid": testCluster}), obj("a", "", nil), obj("b", "", nil), obj("infra", "", nil)}
		tt.objects["deployments"] = []any{deployment("a", "web")}
		s := scan(t, newAPI(t, tt.objects))
		n := mustNode(t, s, workload)
		if got, ok := n.Properties[model.PropExposed]; !ok || got != tt.exposed {
			t.Errorf("%s: exposed %v", tt.name, got)
		}
		describe := func(e model.Edge) string {
			return fmt.Sprintf("%s %v", e.Properties[model.PropScope], e.Properties[model.PropPorts])
		}
		var direct, through []string
		for _, e := range edges(s, model.InternetID, model.EdgeExposes) {
			if e.To == workload {
				direct = append(direct, describe(e))
				continue
			}
			for _, r := range edges(s, e.To, model.EdgeRoutesTo) {
				if r.To == workload {
					through = append(through, describe(e))
				}
			}
		}
		if got := strings.Join(direct, "; "); got != tt.direct {
			t.Errorf("%s: direct %q", tt.name, got)
		}
		if got := strings.Join(through, "; "); got != tt.through {
			t.Errorf("%s: through a balancer %q", tt.name, got)
		}
	}
}

func TestHostPortsAndNetwork(t *testing.T) {
	pod := func(name string, spec m) m {
		return with(obj(name, "a", nil), m{"spec": spec, "status": m{"phase": "Running"}})
	}
	c := func(ports ...m) []any {
		list := []any{}
		for _, p := range ports {
			list = append(list, p)
		}
		return []any{m{"name": "c", "image": "c", "ports": list}}
	}
	s := scan(t, newAPI(t, map[string][]any{"pods": {
		pod("hostport", m{"containers": c(m{"containerPort": 80, "hostPort": 8080, "protocol": "UDP"})}),
		pod("hostnet", m{"hostNetwork": true, "containers": c(m{"containerPort": 9100})}),
		pod("silent", m{"hostNetwork": true, "containers": c()}),
	}}))
	for name, want := range map[string]string{"hostport": "true [udp/8080]", "hostnet": "true [tcp/9100]", "silent": "<nil> <nil>"} {
		n := mustNode(t, s, id(model.NodeWorkload, "a/pod/"+name))
		if got := fmt.Sprint(n.Properties[model.PropExposed], " ", n.Properties[model.PropPublishedPorts]); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestIssuerAndIDs(t *testing.T) {
	for in, want := range map[string]string{
		"https://oidc.eks.us-east-1.amazonaws.com/id/AB":     "oidc.eks.us-east-1.amazonaws.com/id/AB",
		"https://kubernetes.default.svc.cluster.local":       "",
		"https://kubernetes.default.svc":                     "",
		"https://127.0.0.1:6443":                             "",
		"http://issuer.example.com":                          "",
		"kubernetes/serviceaccount":                          "",
		"https://eastus.oic.prod-aks.azure.com/tenant/uuid/": "eastus.oic.prod-aks.azure.com/tenant/uuid/",
	} {
		if got := issuer(in); got != want {
			t.Errorf("issuer(%q) = %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"aws:///us-east-1a/i-0abc":                    "aws:i-0abc",
		"aws:///us-east-1a/x/fargate-ip-10-0-0-1.ec2": "",
		"azure:///subscriptions/ABC/resourceGroups/RG/providers/Microsoft.Compute/virtualMachineScaleSets/pool/virtualMachines/0": "azure:/subscriptions/abc/resourcegroups/rg/providers/microsoft.compute/virtualmachinescalesets/pool/virtualmachines/0",
		"gce://project/us-central1-a/node-1": "gcp:project/us-central1-a/node-1",
		"gce://project/node-1":               "",
		"k3s://node":                         "",
		"":                                   "",
	} {
		if got := instanceID(in); got != want {
			t.Errorf("instanceID(%q) = %q", in, got)
		}
	}
}

// A GKE cluster is known to Google by its project.
func TestGoogleSubject(t *testing.T) {
	a := newAPI(t, map[string][]any{"serviceaccounts": {obj("web", "a", nil)}})
	a.extra["issuer"] = func(w httpWriter, _ *httpRequest) bool {
		fmt.Fprint(w, `{"issuer":"https://container.googleapis.com/v1/projects/demo/locations/l/clusters/c"}`)
		return true
	}
	s := scan(t, a, func(o *Options) {
		o.Kubeconfig = writeFile(t, "c", config("server: https://127.0.0.1:6443", "token: x"))
	})
	n := mustNode(t, s, id(model.NodeIdentity, "a/serviceaccount/web"))
	want := "[container.googleapis.com/v1/projects/demo/locations/l/clusters/c system:serviceaccount:a:web demo.svc.id.goog system:serviceaccount:a:web]"
	if got := fmt.Sprint(n.Properties[model.PropOIDCSubjects]); got != want {
		t.Errorf("subjects %s", got)
	}
	// A cluster on this machine has no endpoint to be joined on.
	c := mustNode(t, s, "cluster:kubernetes:"+testCluster)
	if v, ok := c.Properties[model.PropEndpoint]; ok {
		t.Errorf("endpoint %v", v)
	}
}
