package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Vasant18/Kestrel/internal/rules"
)

type m = map[string]any

func pod(container m) m {
	c := m{"name": "c", "image": "registry.example.com/c:1.0"}
	for k, v := range container {
		c[k] = v
	}
	return m{"apiVersion": "v1", "kind": "Pod", "metadata": m{"name": "p"}, "spec": m{"containers": []any{c}}}
}

func hardened() m {
	p := pod(m{
		"securityContext": m{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": m{"drop": []any{"ALL"}}},
		"resources":       m{"limits": m{"cpu": "1", "memory": "1Gi"}},
	})
	spec := p["spec"].(m)
	spec["securityContext"] = m{"runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": m{"type": "RuntimeDefault"}}
	spec["automountServiceAccountToken"] = false
	return p
}

var privileged = pod(m{"securityContext": m{"privileged": true}})

func handler(t *testing.T, o Options) *Handler {
	t.Helper()
	if o.Rules == nil {
		set, err := rules.Builtin()
		if err != nil {
			t.Fatal(err)
		}
		o.Rules = set
	}
	h, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func ask(t *testing.T, h http.Handler, operation string, object, old any) *response {
	t.Helper()
	body, err := json.Marshal(m{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": m{"uid": "u-1", "namespace": "shop", "operation": operation, "object": object, "oldObject": old}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, ValidatePath, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out review
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || out.Response == nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if out.APIVersion != "admission.k8s.io/v1" || out.Kind != "AdmissionReview" || out.Response.UID != "u-1" {
		t.Fatalf("answer %s", w.Body)
	}
	return out.Response
}

func TestReview(t *testing.T) {
	warn, deny := handler(t, Options{}), handler(t, Options{Mode: ModeDeny})
	unreadable := m{"kind": "Pod", "spec": "x"}
	deployment := func(p m) m {
		return m{"kind": "Deployment", "metadata": m{"name": "d"}, "spec": m{"template": m{"spec": p["spec"]}}}
	}
	scaled := deployment(privileged)
	scaled["metadata"] = m{"name": "d", "finalizers": []any{}}

	tests := []struct {
		name        string
		h           *Handler
		operation   string
		object, old any
		allowed     bool
		says        string // in a warning or in the refusal; "" for silence
	}{
		{"privileged, warn", warn, "CREATE", privileged, nil, true, "KUBE-WL-001 HIGH"},
		{"privileged, deny", deny, "CREATE", privileged, nil, false, "KUBE-WL-001 HIGH"},
		{"a controller", deny, "CREATE", deployment(privileged), nil, false, "shop/d"},
		{"hardened", warn, "CREATE", hardened(), nil, true, ""},
		{"hardened, deny", deny, "CREATE", hardened(), nil, true, ""},
		{"what is only medium is a warning", deny, "CREATE", pod(nil), nil, true, "KUBE-WL-010 MEDIUM"},
		{"unreadable, warn", warn, "CREATE", unreadable, nil, true, "could not be read"},
		{"unreadable, deny", deny, "CREATE", unreadable, nil, false, "could not be read"},
		{"no object, deny", deny, "CREATE", nil, nil, false, "could not be read"},
		{"not a workload", deny, "CREATE", m{"kind": "ConfigMap"}, nil, true, ""},
		{"deleting", deny, "DELETE", nil, privileged, true, ""},
		{"a change that adds it", deny, "UPDATE", deployment(privileged), deployment(hardened()), false, "KUBE-WL-001"},
		{"a change to what was let in", deny, "UPDATE", scaled, deployment(privileged), true, "KUBE-WL-001"},
		{"a change from what can not be read", deny, "UPDATE", privileged, unreadable, false, "KUBE-WL-001"},
	}
	for _, tt := range tests {
		got := ask(t, tt.h, tt.operation, tt.object, tt.old)
		said := strings.Join(got.Warnings, "\n")
		if got.Status != nil {
			said += "\n" + got.Status.Message
			if got.Status.Code != 403 {
				t.Errorf("%s: code %d", tt.name, got.Status.Code)
			}
		}
		if got.Allowed != tt.allowed || (tt.says == "") != (said == "") || !strings.Contains(said, tt.says) {
			t.Errorf("%s: allowed %v, said %q", tt.name, got.Allowed, said)
		}
		for _, w := range got.Warnings {
			if len(w) > maxWarning {
				t.Errorf("%s: a warning of %d bytes", tt.name, len(w))
			}
		}
		if len(got.Warnings) > maxWarnings+1 {
			t.Errorf("%s: %d warnings", tt.name, len(got.Warnings))
		}
	}
}

func TestSecretsAreNotEchoed(t *testing.T) {
	password := "hunter2-" + "not-real-password"
	got := ask(t, handler(t, Options{Mode: ModeDeny}), "CREATE", pod(m{"env": []any{m{"name": "DB_PASSWORD", "value": password}}}), nil)
	out, _ := json.Marshal(got)
	if got.Allowed || !strings.Contains(string(out), "KUBE-WL-023") || strings.Contains(string(out), password) {
		t.Errorf("%s", out)
	}
}

func TestExceptions(t *testing.T) {
	set, err := rules.Parse([]byte(`
extends: builtin
exceptions:
  - {rule: KUBE-WL-001, resource: "workload:kubernetes:c1/shop/pod/p", reason: agreed}
  - {rule: KUBE-WL-008, resource: "workload:kubernetes:*/shop/pod/p", reason: old, until: 2020-01-01}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := ask(t, handler(t, Options{Mode: ModeDeny, Rules: set, Cluster: "c1"}), "CREATE", privileged, nil)
	said, _ := json.Marshal(got)
	if strings.Contains(string(said), "KUBE-WL-001") || !strings.Contains(string(said), "KUBE-WL-008") {
		t.Errorf("%s", said)
	}
}

func TestNew(t *testing.T) {
	none, err := rules.Parse([]byte(`posture_rules: [{id: X, severity: LOW, category: compute, title: t, resource: BUCKET, where: [{property: public, is: true}], fix: f, admission: true}]`))
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"no rules": {}, "nothing for workloads": {Rules: none}, "an unknown mode": {Mode: "block", Rules: set},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRefusedRequests(t *testing.T) {
	h := handler(t, Options{})
	good := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u","operation":"CREATE"}}`
	tests := []struct {
		name, method, kind, body string
		code                     int
	}{
		{"get", "GET", "application/json", "", 405},
		{"a form", "POST", "text/plain", good, 415},
		{"too large", "POST", "application/json", `{"x":"` + strings.Repeat("a", maxReview) + `"}`, 413},
		{"not JSON", "POST", "application/json", "{", 400},
		{"another version", "POST", "application/json", strings.Replace(good, "k8s.io/v1", "k8s.io/v1beta1", 1), 400},
		{"no request", "POST", "application/json", `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`, 400},
		{"no uid", "POST", "application/json", strings.Replace(good, `"u"`, `""`, 1), 400},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(tt.method, ValidatePath, strings.NewReader(tt.body))
		r.Header.Set("Content-Type", tt.kind)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.code {
			t.Errorf("%s: %d", tt.name, w.Code)
		}
	}
}

func TestManifest(t *testing.T) {
	out, err := Manifest(ManifestOptions{Image: "registry.example.com/kestrel:1", Mode: ModeDeny})
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string]m{}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var o m
		if err := dec.Decode(&o); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		objects[o["kind"].(string)] = o
	}
	for _, kind := range []string{"Namespace", "ServiceAccount", "Secret", "Deployment", "Service", "NetworkPolicy", "ValidatingWebhookConfiguration"} {
		if objects[kind] == nil {
			t.Errorf("no %s", kind)
		}
	}
	// The webhook is given what it judges, so it needs no right at all.
	for _, kind := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		if objects[kind] != nil {
			t.Errorf("a %s is installed", kind)
		}
	}
	hook := objects["ValidatingWebhookConfiguration"]["webhooks"].([]any)[0].(m)
	if hook["failurePolicy"] != "Ignore" || hook["sideEffects"] != "None" {
		t.Errorf("webhook %v", hook)
	}
	skipped := hook["namespaceSelector"].(m)["matchExpressions"].([]any)[0].(m)
	values, _ := json.Marshal(skipped["values"])
	if skipped["operator"] != "NotIn" || string(values) != `["kube-system","kestrel-system"]` {
		t.Errorf("namespaces %v", skipped)
	}

	// The deployment the manifest installs passes the rules it enforces.
	deployment := objects["Deployment"]
	got := ask(t, handler(t, Options{Mode: ModeDeny}), "CREATE", deployment, nil)
	if !got.Allowed || len(got.Warnings) > 0 {
		t.Errorf("Kestrel's own deployment: %v %v", got.Warnings, got.Status)
	}

	// The certificate is for the service and signed by the authority given.
	data := objects["Secret"]["data"].(m)
	decode := func(v any) []byte {
		b, err := base64.StdEncoding.DecodeString(v.(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(decode(hook["clientConfig"].(m)["caBundle"])) {
		t.Fatal("no authority")
	}
	block, _ := pem.Decode(decode(data["tls.crt"]))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "kestrel-admission.kestrel-system.svc"}); err != nil {
		t.Error(err)
	}

	for name, o := range map[string]ManifestOptions{
		"no image":        {},
		"kube-system":     {Image: "i", Namespace: "kube-system"},
		"a strange name":  {Image: "i", Namespace: "a\nkind: Pod"},
		"an unknown mode": {Image: "i", Mode: "block"},
		"half a pair":     {Image: "i", Cert: []byte("x")},
	} {
		if _, err := Manifest(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestServe(t *testing.T) {
	ca, cert, key, err := selfSigned("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for file, data := range map[string][]byte{certFile: cert, keyFile: key} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	free.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	h := handler(t, Options{})
	go func() { done <- Serve(ctx, addr, certFile, keyFile, h) }()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: webhookName + ".test.svc"}}}
	var res *http.Response
	for range 100 {
		if res, err = client.Get("https://" + addr + HealthPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Errorf("health %d", res.StatusCode)
	}
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: webhookName + ".test.svc", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}}}
	if _, err := old.Get("https://" + addr + HealthPath); err == nil {
		t.Error("TLS 1.1 was accepted")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the server did not stop")
	}
	if _, err := Server(addr, certFile+".none", keyFile, nil); err == nil {
		t.Error("a missing certificate was accepted")
	}
}

// kubectl prints a warning as it is.
func TestWarningsHoldNoControlCharacters(t *testing.T) {
	set, err := rules.Parse([]byte(`posture_rules: [{id: X, severity: LOW, category: compute, title: "t\e[2J", resource: WORKLOAD, where: [{property: privileged, is: true}], fix: f, admission: true}]`))
	if err != nil {
		t.Fatal(err)
	}
	got := ask(t, handler(t, Options{Rules: set}), "CREATE", privileged, nil)
	if said := strings.Join(got.Warnings, "\n"); !strings.Contains(said, "t?[2J") {
		t.Errorf("warnings %q", said)
	}
}
