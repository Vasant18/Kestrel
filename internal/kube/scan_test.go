package kube

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

var (
	digest = "sha256:" + strings.Repeat("a", 64)
	ctrA   = strings.Repeat("1", 64)
	ctrB   = strings.Repeat("2", 64)
	ctrC   = strings.Repeat("3", 64)
	// A made-up value with the shape of a password.
	password = "hunter2-" + "not-real-password"
	// A value that must appear nowhere: it is in an annotation, which is dropped.
	leaked = "leaked-" + "annotation-value"
)

func owned(kind, name string) []any {
	return []any{m{"kind": kind, "name": name, "controller": true}}
}

func template(labels m, spec m) m { return m{"metadata": m{"labels": labels}, "spec": spec} }

func hardened() m {
	return m{
		"serviceAccountName": "api",
		"securityContext":    m{"runAsNonRoot": true, "runAsUser": 10001, "seccompProfile": m{"type": "RuntimeDefault"}},
		"containers": []any{m{
			"name": "api", "image": "registry.example.com/api@" + digest,
			"securityContext": m{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": m{"drop": []any{"ALL"}}},
			"resources":       m{"limits": m{"cpu": "100m", "memory": "64Mi"}, "requests": m{"cpu": "50m", "memory": "32Mi"}},
			"livenessProbe":   m{"httpGet": m{"port": 8080}},
			"readinessProbe":  m{"tcpSocket": m{"port": 8080}},
		}},
	}
}

func weak() m {
	return m{
		"serviceAccountName": "web",
		"nodeName":           "node-a",
		"volumes":            []any{m{"name": "host", "hostPath": m{"path": "/"}}, m{"name": "logs", "persistentVolumeClaim": m{"claimName": "logs"}}},
		"initContainers": []any{m{"name": "setup", "image": "busybox",
			"volumeMounts": []any{m{"name": "logs", "mountPath": "/logs"}}}},
		"containers": []any{m{
			"name": "web", "image": "nginx:latest",
			"securityContext": m{"privileged": true},
			"env":             []any{m{"name": "DB_PASSWORD", "value": password}, m{"name": "OTHER", "valueFrom": m{"secretKeyRef": m{"name": "s", "key": "k"}}}},
			"ports":           []any{m{"containerPort": 80}},
			"volumeMounts":    []any{m{"name": "host", "mountPath": "/host"}},
		}},
	}
}

func fixture() map[string][]any {
	annotated := m{
		"annotations": m{
			"kubectl.kubernetes.io/last-applied-configuration": leaked,
			"eks.amazonaws.com/role-arn":                       "arn:aws:iam::111122223333:role/web",
		},
		"managedFields": []any{m{"manager": leaked}},
	}
	webPod := with(obj("web-7d9f-x1", "shop", m{"labels": m{"app": "web"}, "ownerReferences": owned("ReplicaSet", "web-7d9f"), "annotations": m{"note": leaked}}), m{
		"spec": weak(),
		"status": m{
			"phase": "Running",
			"containerStatuses": []any{
				m{"name": "web", "containerID": "containerd://" + ctrB, "imageID": "docker.io/library/nginx@" + "sha256:" + strings.Repeat("b", 64)},
			},
			"initContainerStatuses":      []any{m{"name": "setup", "containerID": "containerd://" + ctrA}},
			"ephemeralContainerStatuses": []any{m{"name": "debug", "containerID": "cri-o://" + ctrC}, m{"name": "bad", "containerID": "containerd://" + strings.Repeat("A", 64)}},
		},
	})
	second := with(obj("web-7d9f-x2", "shop", m{"labels": m{"app": "web"}, "ownerReferences": owned("ReplicaSet", "web-7d9f")}), m{
		"spec": weak(),
		"status": m{"phase": "Running", "containerStatuses": []any{
			m{"name": "web", "containerID": "docker://" + ctrB}, m{"name": "x", "containerID": "containerd://short"},
		}},
	})
	return map[string][]any{
		"namespaces": {
			obj("kube-system", "", m{"uid": testCluster}),
			obj("shop", "", nil),
			obj("safe", "", m{"labels": m{enforceLabel: "restricted"}}),
		},
		"nodes": {with(obj("node-a", "", m{"labels": m{"topology.kubernetes.io/region": "us-east-1"}}), m{
			"spec": m{"providerID": "aws:///us-east-1a/i-0abc123"},
			"status": m{"addresses": []any{m{"type": "InternalIP", "address": "10.0.0.4"}, m{"type": "ExternalIP", "address": "203.0.113.5"}},
				"nodeInfo": m{"osImage": "Linux"}},
		})},
		"deployments": {
			with(obj("web", "shop", annotated), m{"spec": m{"replicas": 2, "template": template(m{"app": "web"}, weak())}}),
			with(obj("api", "safe", nil), m{"spec": m{"replicas": 1, "template": template(m{"app": "api"}, hardened())}}),
		},
		"replicasets": {
			with(obj("web-7d9f", "shop", m{"ownerReferences": owned("Deployment", "web")}), m{"spec": m{"template": template(nil, weak())}}),
			// One kept for rolling back.
			with(obj("web-old", "shop", m{"ownerReferences": owned("Deployment", "web")}), m{"spec": m{"replicas": 0, "template": template(nil, weak())}}),
		},
		"cronjobs": {with(obj("backup", "safe", nil), m{"spec": m{"jobTemplate": m{"spec": m{"template": template(nil, hardened())}}}})},
		"jobs":     {with(obj("backup-1", "safe", m{"ownerReferences": owned("CronJob", "backup")}), m{"spec": m{"template": template(nil, hardened())}})},
		"pods": {
			webPod, second,
			with(obj("lonely", "safe", nil), m{"spec": hardened(), "status": m{"phase": "Running"}}),
			with(obj("etcd-node-a", "kube-system", m{"ownerReferences": []any{m{"kind": "Node", "name": "node-a", "controller": true}}}), m{
				"spec": m{"containers": []any{m{"name": "etcd", "image": "etcd:3"}}, "hostNetwork": true, "nodeName": "node-a"}, "status": m{"phase": "Running"},
			}),
		},
		"services": {
			with(obj("web", "shop", nil), m{"spec": m{"type": "NodePort", "selector": m{"app": "web"}, "ports": []any{m{"port": 80, "nodePort": 30080}}}}),
			with(obj("api", "safe", nil), m{"spec": m{"type": "ClusterIP", "selector": m{"app": "api"}, "ports": []any{m{"port": 80}}}}),
		},
		"serviceaccounts": {
			obj("web", "shop", annotated),
			with(obj("api", "safe", nil), m{"automountServiceAccountToken": false}),
			obj("default", "safe", nil),
		},
		"networkpolicies":   {with(obj("deny", "safe", nil), m{"spec": m{"podSelector": m{}, "policyTypes": []any{"Ingress"}}})},
		"persistentvolumes": {with(obj("pv1", "", nil), m{"spec": m{"hostPath": m{"path": "/var/log"}, "claimRef": m{"namespace": "shop", "name": "logs"}}})},
		"secrets":           {obj("db", "shop", annotated), obj("tls", "shop", nil)},
		"clusterroles":      {with(obj("cluster-admin", "", nil), m{"rules": []any{m{"verbs": []any{"*"}, "apiGroups": []any{"*"}, "resources": []any{"*"}}}})},
		"clusterrolebindings": {with(obj("web-admin", "", nil), m{
			"roleRef":  m{"kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []any{m{"kind": "ServiceAccount", "namespace": "shop", "name": "web"}},
		})},
	}
}

func TestScan(t *testing.T) {
	a := newAPI(t, fixture())
	s := scan(t, a)
	if !s.Complete || len(s.Warnings) > 0 {
		t.Errorf("warnings: %q", s.Warnings)
	}
	if got := s.Source; got.Kind != "kubernetes" || got.ID != testCluster || got.Label != "test" {
		t.Errorf("source %+v", got)
	}
	for _, n := range s.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s: %v", n.ID, err)
		}
	}
	for _, e := range s.Edges {
		if err := model.CheckProperties(e.Properties); err != nil {
			t.Errorf("%s %s %s: %v", e.From, e.Type, e.To, err)
		}
	}
	text, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	stored(t, s)
	for _, value := range []string{password, leaked, testToken} {
		if strings.Contains(string(text), value) {
			t.Errorf("%q is in the scan", value)
		}
	}

	web := id(model.NodeWorkload, "shop/deployment/web")
	api := id(model.NodeWorkload, "safe/deployment/api")
	var workloads []string
	for _, n := range s.Nodes {
		if n.Type == model.NodeWorkload {
			workloads = append(workloads, short(n.ID))
		}
	}
	slices.Sort(workloads)
	want := "workload:kube-system/pod/etcd-node-a workload:safe/cronjob/backup workload:safe/deployment/api workload:safe/pod/lonely workload:shop/deployment/web"
	if got := strings.Join(workloads, " "); got != want {
		t.Errorf("workloads %s", got)
	}

	check := func(nodeID string, want m) {
		t.Helper()
		n := mustNode(t, s, nodeID)
		for name, value := range want {
			got, present := n.Properties[name]
			if value == nil {
				if present {
					t.Errorf("%s %s = %v, want it left out", short(nodeID), name, got)
				}
				continue
			}
			if fmt.Sprint(got) != fmt.Sprint(value) || !present {
				t.Errorf("%s %s = %v (present %v), want %v", short(nodeID), name, got, present, value)
			}
		}
	}
	check(web, m{
		model.PropIsRoot: nil, model.PropPrivileged: true, model.PropExposed: true, model.PropKubeHostPath: true,
		model.PropPublishedPorts: []string{"tcp/30080"}, model.PropKubePodSecurity: "privileged",
		model.PropKubeCPULimit: false, model.PropKubeLivenessProbe: false, model.PropKubeMutableTag: true,
		model.PropKubeSecretEnv: true, model.PropKubeTokenMounted: true, model.PropNetworkPolicy: false,
		model.PropKubeEscalation: true, model.PropKubeSeccomp: "Unconfined", model.PropKubeReplicas: 2,
		model.PropContainerIDs: []string{ctrA, ctrB, ctrC}, model.PropRunning: true,
		model.PropImages: []string{"busybox", "nginx:latest"},
	})
	check(api, m{
		model.PropIsRoot: false, model.PropPrivileged: false, model.PropExposed: false, model.PropKubeHostPath: false,
		model.PropKubePodSecurity: "restricted", model.PropKubeCPULimit: true, model.PropKubeMemoryLimit: true,
		model.PropKubeLivenessProbe: true, model.PropKubeReadinessProbe: true, model.PropKubeMutableTag: false,
		model.PropKubeUnpinned: false, model.PropKubeTokenMounted: false, model.PropNetworkPolicy: true,
		model.PropKubeEscalation: false, model.PropKubeSeccomp: "RuntimeDefault", model.PropKubeDropsAllCaps: true,
		model.PropKubeNetRaw: false, model.PropKubeNonRoot: true, model.PropContainerIDs: []string{},
	})
	check(id(model.NodeWorkload, "safe/cronjob/backup"), m{model.PropKubeLivenessProbe: nil, model.PropKubeBatch: true})
	check(id(model.NodeWorkload, "kube-system/pod/etcd-node-a"), m{model.PropExposed: nil, model.PropHostNetwork: true, model.PropKubeSystem: true})
	check(id(model.NodeMachine, "node/node-a"), m{
		model.PropInstanceID: "aws:i-0abc123", model.PropRegion: "us-east-1", model.PropPublicIP: "203.0.113.5", model.PropExposed: nil,
	})
	check("cluster:kubernetes:"+testCluster, m{
		model.PropEndpoint: "api.example.com", model.PropKubeVersion: "v1.33.1", model.PropKubeAdmission: true,
	})
	check(id(model.NodeNamespace, "safe"), m{model.PropKubeNamespacePolicy: true, model.PropKubeEnforcedLevel: "restricted"})
	check(id(model.NodeNamespace, "shop"), m{model.PropKubeNamespacePolicy: false, model.PropKubeEnforcedLevel: "none", model.PropKubeWorkloads: 1})

	webAccount := id(model.NodeIdentity, "shop/serviceaccount/web")
	check(webAccount, m{
		model.PropCloudIdentity: "arn:aws:iam::111122223333:role/web", model.PropAdmin: true, model.PropEscalates: false,
		model.PropKubeClusterAdmin: true, model.PropKubeUsedBy: 1,
		model.PropOIDCSubjects: []string{
			"oidc.example.com/id/ABC system:serviceaccount:shop:web", "endpoint:api.example.com system:serviceaccount:shop:web",
		},
	})
	check(id(model.NodeIdentity, "safe/serviceaccount/api"), m{model.PropAdmin: false, model.PropEscalates: false, model.PropKubeUsedBy: 0})

	for _, tt := range []struct {
		from string
		kind model.EdgeType
		want string
	}{
		{web, model.EdgeRunsAs, "identity:shop/serviceaccount/web"},
		{web, model.EdgeRunsOn, "machine:node/node-a"},
		{web, model.EdgeUsesImage, "image:sha256:" + strings.Repeat("b", 64)},
		{web, model.EdgeHasSecret, "secret:workload:shop/deployment/web:DB_PASSWORD"},
		{web, model.EdgeMounts, "hostpath:" + testCluster + ":/ hostpath:" + testCluster + ":/var/log"},
		{api, model.EdgeRunsAs, ""},
		{api, model.EdgeUsesImage, "image:" + digest},
		{model.InternetID, model.EdgeExposes, "workload:shop/deployment/web"},
		{webAccount, model.EdgeControls, "cluster:kubernetes:" + testCluster},
		{webAccount, model.EdgeCanRead, "secret_store:kube-system/secrets secret_store:safe/secrets secret_store:shop/secrets"},
	} {
		if got := targets(s, tt.from, tt.kind); got != tt.want {
			t.Errorf("%s %s: %q, want %q", short(tt.from), tt.kind, got, tt.want)
		}
	}
	for _, e := range edges(s, model.InternetID, model.EdgeExposes) {
		if model.String(e.Properties, model.PropScope) != model.ScopeNetwork || fmt.Sprint(e.Properties[model.PropPorts]) != "[tcp/30080]" {
			t.Errorf("exposure %v", e.Properties)
		}
	}
	// Without the flag, secrets are not asked for.
	if n := a.paths()["/api/v1/secrets"]; n != 0 {
		t.Errorf("secrets were listed %d times", n)
	}
	check(id(model.NodeSecretStore, "shop/secrets"), m{model.PropCount: nil, model.PropKubeSecretNames: nil})

	// Every request is a GET with the token, and nothing else.
	for _, r := range a.seen {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("%s %s sent %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
	}
}

func TestSecretNames(t *testing.T) {
	a := newAPI(t, fixture())
	s := scan(t, a, func(o *Options) { o.SecretNames = true })
	stored(t, s)
	store := mustNode(t, s, id(model.NodeSecretStore, "shop/secrets"))
	if got := fmt.Sprint(store.Properties[model.PropKubeSecretNames], store.Properties[model.PropCount]); got != "[db tls] 2" {
		t.Errorf("names %s", got)
	}
	text, _ := json.Marshal(s)
	if strings.Contains(string(text), leaked) {
		t.Error("an annotation of a secret is in the scan")
	}
	for _, r := range a.seen {
		if r.URL.Path == "/api/v1/secrets" && r.Header.Get("Accept") != metadataList {
			t.Errorf("Accept %q", r.Header.Get("Accept"))
		}
	}

	// A server that answers with the objects themselves is not believed.
	a = newAPI(t, fixture())
	a.extra["secrets"] = func(w httpWriter, _ *httpRequest) bool {
		json.NewEncoder(w).Encode(m{"kind": "SecretList", "apiVersion": "v1", "items": []any{with(obj("db", "shop", nil), m{"data": m{"k": leaked}})}})
		return true
	}
	s = scan(t, a, func(o *Options) { o.SecretNames = true })
	if s.Complete || !strings.Contains(strings.Join(s.Warnings, "\n"), "metadata only") {
		t.Errorf("warnings %q", s.Warnings)
	}
	if n := mustNode(t, s, id(model.NodeSecretStore, "shop/secrets")); n.Properties[model.PropCount] != nil {
		t.Errorf("count %v from a refused answer", n.Properties[model.PropCount])
	}
}

// What can not be read is unknown, not fine.
func TestDenied(t *testing.T) {
	a := newAPI(t, fixture())
	for _, name := range []string{"services", "networkpolicies", "serviceaccounts", "rolebindings", "nodes"} {
		a.fail(name, 403)
	}
	a.fail("httproutes", 404) // not installed, which is an answer
	s := scan(t, a)
	if s.Complete {
		t.Error("the scan says it is complete")
	}
	warnings := strings.Join(s.Warnings, "\n")
	for _, want := range []string{"list services was denied", "list nodes was denied", "list rolebindings.rbac.authorization.k8s.io was denied"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("no warning %q in %s", want, warnings)
		}
	}
	if strings.Contains(warnings, "httproutes") {
		t.Errorf("an API that is not installed is not a gap: %s", warnings)
	}
	api := mustNode(t, s, id(model.NodeWorkload, "safe/deployment/api"))
	for _, name := range []string{model.PropExposed, model.PropNetworkPolicy} {
		if v, ok := api.Properties[name]; ok {
			t.Errorf("%s = %v without what says so", name, v)
		}
	}
	// The service account says whether its token is mounted, and was not read.
	lonely := mustNode(t, s, id(model.NodeWorkload, "safe/pod/lonely"))
	if v, ok := lonely.Properties[model.PropKubeTokenMounted]; ok {
		t.Errorf("token mounted = %v", v)
	}
	account := mustNode(t, s, id(model.NodeIdentity, "safe/serviceaccount/api"))
	for _, name := range []string{model.PropAdmin, model.PropEscalates, model.PropKubeGrants} {
		if v, ok := account.Properties[name]; ok {
			t.Errorf("%s = %v without all of access control", name, v)
		}
	}
	// What was found is still said.
	if web := mustNode(t, s, id(model.NodeIdentity, "shop/serviceaccount/web")); web.Properties[model.PropAdmin] != true {
		t.Errorf("admin %v", web.Properties)
	}
	// A node that was not read is only named.
	if n := mustNode(t, s, id(model.NodeMachine, "node/node-a")); n.Properties[model.PropStub] != true {
		t.Errorf("node %v", n.Properties)
	}
}

func TestPodsNotRead(t *testing.T) {
	a := newAPI(t, fixture())
	a.fail("pods", 403)
	s := scan(t, a)
	web := mustNode(t, s, id(model.NodeWorkload, "shop/deployment/web"))
	for _, name := range []string{model.PropContainerIDs, model.PropRunning, model.PropExposed} {
		if v, ok := web.Properties[name]; ok && !(name == model.PropExposed && v == true) {
			t.Errorf("%s = %v without pods", name, v)
		}
	}
	if web.Properties[model.PropPrivileged] != true {
		t.Error("the template was not judged")
	}
}

// stored checks that what is written and read back holds no null, which would
// turn an answer into something unknown.
func stored(t *testing.T, s *model.Scan) {
	t.Helper()
	text, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back model.Scan
	if err := json.Unmarshal(text, &back); err != nil {
		t.Fatal(err)
	}
	for _, n := range back.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s after storing: %v", n.ID, err)
		}
	}
	for _, e := range back.Edges {
		if err := model.CheckProperties(e.Properties); err != nil {
			t.Errorf("%s %s after storing: %v", e.From, e.Type, err)
		}
	}
}

// A name no cluster would give must not become a part of an id: it could pass
// for another resource.
func TestHostileNames(t *testing.T) {
	spec := m{"containers": []any{m{"name": "c", "image": "c"}}}
	workload := func(name, namespace string) m {
		return with(obj(name, namespace, nil), m{"spec": m{"template": template(nil, spec)}})
	}
	a := newAPI(t, map[string][]any{
		"namespaces":      {obj("kube-system", "", m{"uid": testCluster}), obj("a/b", "", nil)},
		"deployments":     {workload("x/serviceaccount/y", "a"), workload("fine", "a"), workload("bad\nname", "a"), workload("w", "")},
		"serviceaccounts": {obj("../../kube-system/serviceaccount/root", "a", nil)},
		"nodes":           {obj("n/1", "", nil)},
	})
	s := scan(t, a)
	for _, n := range s.Nodes {
		if strings.Count(short(n.ID), "/") > 3 || strings.ContainsAny(n.ID, "\n ") || strings.Contains(n.ID, "..") {
			t.Errorf("node %q", n.ID)
		}
	}
	mustNode(t, s, id(model.NodeWorkload, "a/deployment/fine"))
	if s.Complete || !strings.Contains(strings.Join(s.Warnings, " "), "6 objects") {
		t.Errorf("warnings %q", s.Warnings)
	}
}
