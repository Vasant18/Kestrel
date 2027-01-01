package kube

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func b64(data []byte) string { return base64.StdEncoding.EncodeToString(data) }

// certificate makes a key and a self-signed certificate for a test.
func certificate(t *testing.T) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
}

func noEnv(string) string { return "" }

// tlsAPI is an API server reached over TLS, which answers only the list of
// namespaces and records who asked.
func tlsAPI(t *testing.T, seen *[]*http.Request, status func(r *http.Request) int) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = append(*seen, r.Clone(context.Background()))
		}
		if status != nil {
			if code := status(r); code != 200 {
				w.WriteHeader(code)
				return
			}
		}
		json.NewEncoder(w).Encode(m{"kind": "NamespaceList", "items": []any{obj("kube-system", "", m{"uid": testCluster})}})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return server, "server: " + server.URL + "\ncertificate-authority-data: " + b64(ca)
}

func signInWith(t *testing.T, kubeconfig string, change ...func(*Options)) (*Collector, error) {
	t.Helper()
	o := Options{Kubeconfig: writeFile(t, "config", kubeconfig), Home: t.TempDir(), Getenv: noEnv,
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Error("a program was run")
			return nil, os.ErrNotExist
		}}
	for _, f := range change {
		f(&o)
	}
	return New(context.Background(), o)
}

func TestCredentials(t *testing.T) {
	var seen []*http.Request
	_, cluster := tlsAPI(t, &seen, nil)
	cert, key := certificate(t)
	tokenPath := writeFile(t, "token", "from-the-file\n")
	certPath, keyPath := writeFile(t, "cert.pem", string(cert)), writeFile(t, "key.pem", string(key))

	tests := []struct {
		name, user, bearer, credential string
		cert                           bool
	}{
		{"token", "token: " + testToken, testToken, "token of context test", false},
		{"the token file wins", "token: unused\ntokenFile: " + tokenPath, "from-the-file", "token file of context test", false},
		{"certificate data", "client-certificate-data: " + b64(cert) + "\nclient-key-data: " + b64(key), "", "client certificate of context test", true},
		{"certificate files", "client-certificate: " + certPath + "\nclient-key: " + keyPath, "", "client certificate of context test", true},
		{"both", "client-certificate: " + certPath + "\nclient-key: " + keyPath + "\ntoken: " + testToken, testToken, "client certificate and token of context test", true},
	}
	for _, tt := range tests {
		seen = nil
		c, err := signInWith(t, config(cluster, tt.user))
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if c.Credential() != tt.credential {
			t.Errorf("%s: credential %q", tt.name, c.Credential())
		}
		r := seen[len(seen)-1]
		want := ""
		if tt.bearer != "" {
			want = "Bearer " + tt.bearer
		}
		if got := r.Header.Get("Authorization"); got != want {
			t.Errorf("%s: Authorization %q", tt.name, got)
		}
		if got := len(r.TLS.PeerCertificates) == 1; got != tt.cert {
			t.Errorf("%s: client certificate sent: %v", tt.name, got)
		}
	}
}

func TestRefusedKubeconfigs(t *testing.T) {
	var seen []*http.Request
	server, cluster := tlsAPI(t, &seen, nil)
	otherCert, _ := certificate(t)
	big := writeFile(t, "big", strings.Repeat("a", maxToken+1))
	token := "token: " + testToken

	tests := []struct {
		name, cluster, user, want string
	}{
		{"no verification of a far server", "server: https://k8s.example.com\ninsecure-skip-tls-verify: true", token, "insecure-skip-tls-verify"},
		{"no verification of a private server", "server: https://10.0.0.1:6443\ninsecure-skip-tls-verify: true", token, "insecure-skip-tls-verify"},
		{"a name that only looks local", "server: https://localhost.example.com\ninsecure-skip-tls-verify: true", token, "insecure-skip-tls-verify"},
		{"another authority", "server: " + server.URL + "\ncertificate-authority-data: " + b64(otherCert), token, "certificate"},
		{"plain http", "server: http://127.0.0.1:1", token, "only https"},
		{"a user in the address", "server: https://user:pw@k8s.example.com", token, "server address"},
		{"a query in the address", "server: https://k8s.example.com/?a=b", token, "server address"},
		{"no server", "server: \"\"", token, "no server"},
		{"a proxy", cluster + "\nproxy-url: socks5://127.0.0.1:1", token, "proxy-url"},
		{"impersonation", cluster, token + "\nas: admin", "as-groups"},
		{"auth provider", cluster, "auth-provider: {name: gcp}", "auth-provider"},
		{"password", cluster, "username: admin\npassword: x", "password"},
		{"nothing", cluster, "{}", "no client certificate"},
		{"a token with a line break", cluster, "token: \"a\\r\\nX-Evil: 1\"", "characters"},
		{"a token file that is too large", cluster, "tokenFile: " + big, "larger"},
		{"a token file that is a device", cluster, "tokenFile: /dev/zero", "regular file"},
		{"a certificate that is a directory", cluster, "client-certificate: /\nclient-key: /", "regular file"},
		{"data that is not base64", cluster, "client-certificate-data: '%%'\nclient-key-data: '%%'", "base64"},
	}
	for _, tt := range tests {
		seen = nil
		_, err := signInWith(t, config(tt.cluster, tt.user))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: the token is in the error", tt.name)
		}
		if len(seen) > 0 {
			t.Errorf("%s: a request was sent", tt.name)
		}
	}

	// A server on this machine may be reached without verification.
	if _, err := signInWith(t, config("server: "+server.URL+"\ninsecure-skip-tls-verify: true", token)); err != nil {
		t.Errorf("loopback: %v", err)
	}
	// A test endpoint elsewhere would be sent the credential.
	_, err := signInWith(t, config(cluster, token), func(o *Options) { o.Endpoint = "http://192.0.2.1:8080" })
	if err == nil || !strings.Contains(err.Error(), "not on this machine") {
		t.Errorf("endpoint: %v", err)
	}
	// A broken file is not quoted: it may hold a token.
	_, err = signInWith(t, "token: "+testToken+"\n\t- broken: [")
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("broken file: %v", err)
	}
}

func TestOrderAndContext(t *testing.T) {
	_, cluster := tlsAPI(t, nil, nil)
	file := func(name string) string {
		return writeFile(t, "config", strings.ReplaceAll(config(cluster, "token: x"), "test", name))
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".kube"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kube", "config"), []byte(strings.ReplaceAll(config(cluster, "token: x"), "test", "home")), 0o600); err != nil {
		t.Fatal(err)
	}
	named, fromEnv := file("named"), file("env")
	env := func(key string) string {
		if key == "KUBECONFIG" {
			return filepath.Join(home, "absent") + string(os.PathListSeparator) + fromEnv
		}
		return ""
	}
	for _, tt := range []struct {
		o    Options
		want string
	}{
		{Options{Kubeconfig: named, Getenv: env, Home: home}, "named"},
		{Options{Getenv: env, Home: home}, "env"},
		{Options{Getenv: noEnv, Home: home}, "home"},
	} {
		c, err := New(context.Background(), tt.o)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Source().Label; got != tt.want {
			t.Errorf("context %q, want %q", got, tt.want)
		}
	}

	two := config(cluster, "token: x") + "- name: other\n  context: {cluster: c, user: u}\n"
	c, err := signInWith(t, two, func(o *Options) { o.Context = "other" })
	if err != nil || c.Source().Label != "other" {
		t.Errorf("context: %v", err)
	}
	if _, err := signInWith(t, two, func(o *Options) { o.Context = "nowhere" }); err == nil {
		t.Error("an unknown context was accepted")
	}
}

func TestInCluster(t *testing.T) {
	var seen []*http.Request
	server, _ := tlsAPI(t, &seen, nil)
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for name, content := range map[string][]byte{"ca.crt": ca, "token": []byte("pod-token")} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host, port, _ := strings.Cut(strings.TrimPrefix(server.URL, "https://"), ":")
	env := map[string]string{"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port}
	c, err := New(context.Background(), Options{Getenv: func(k string) string { return env[k] }, Home: t.TempDir(), serviceDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if c.Credential() != "service account of this pod" || (&scanner{c: c}).endpoint() != "" {
		t.Errorf("credential %q", c.Credential())
	}
	// The token is rotated while the pod runs.
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listAll[namespace](context.Background(), c, "namespaces"); err != nil {
		t.Fatal(err)
	}
	if got := seen[len(seen)-1].Header.Get("Authorization"); got != "Bearer rotated" {
		t.Errorf("Authorization %q", got)
	}
}

// plugin answers as a credential plugin.
func plugin(token string, expires time.Time) []byte {
	status := m{"token": token}
	if !expires.IsZero() {
		status["expirationTimestamp"] = expires.Format(time.RFC3339)
	}
	out, _ := json.Marshal(m{"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": status})
	return out
}

const execUser = `exec:
  apiVersion: client.authentication.k8s.io/v1
  command: ./bin/get-token
  args: [--cluster, demo]
  interactiveMode: Never
  env:
  - {name: PROFILE, value: audit}`

func TestExecPlugin(t *testing.T) {
	var seen []*http.Request
	rejected := false
	_, cluster := tlsAPI(t, &seen, func(r *http.Request) int {
		if r.Header.Get("Authorization") == "Bearer first" && rejected {
			return http.StatusUnauthorized
		}
		return 200
	})
	runs := 0
	var name, args, variables string
	run := func(ctx context.Context, n string, a ...string) ([]byte, error) {
		runs++
		name, args, variables = n, strings.Join(a, " "), strings.Join(ExecEnv(ctx), "\n")
		return plugin(map[int]string{1: "first"}[runs]+map[bool]string{true: "second"}[runs > 1], time.Now().Add(time.Hour)), nil
	}
	file := writeFile(t, "config", config(cluster, execUser))
	c, err := New(context.Background(), Options{Kubeconfig: file, Getenv: noEnv, Home: t.TempDir(), Run: run})
	if err != nil {
		t.Fatal(err)
	}
	if name != filepath.Join(filepath.Dir(file), "bin/get-token") || args != "--cluster demo" {
		t.Errorf("ran %s %s", name, args)
	}
	for _, want := range []string{"PROFILE=audit", `KUBERNETES_EXEC_INFO={"apiVersion":"client.authentication.k8s.io/v1"`, `"interactive":false`} {
		if !strings.Contains(variables, want) {
			t.Errorf("no %s in %s", want, variables)
		}
	}
	if c.Credential() != "exec plugin get-token of context test" || runs != 1 {
		t.Errorf("credential %q after %d runs", c.Credential(), runs)
	}
	// A token the server no longer takes is asked for again, once.
	rejected = true
	if _, err := listAll[namespace](context.Background(), c, "namespaces"); err != nil || runs != 2 {
		t.Errorf("renewal: %v, %d runs", err, runs)
	}

	secret := "printed-" + "by-the-plugin"
	for _, tt := range []struct {
		name, user, want string
		out              []byte
		err              error
	}{
		{"it fails", execUser, "get-token", []byte(secret), errors.New(secret)},
		{"it prints something else", execUser, "did not answer with an ExecCredential", []byte(secret), nil},
		{"another version", execUser, "did not answer", []byte(strings.Replace(string(plugin("t", time.Time{})), "/v1", "/v1beta1", 1)), nil},
		{"it gives nothing", execUser, "neither a token nor a certificate", plugin("", time.Time{}), nil},
		{"a token with a space", execUser, "characters", plugin("a b", time.Time{}), nil},
		{"it needs a terminal", strings.Replace(execUser, "Never", "Always", 1), "terminal", nil, nil},
		{"an unknown version", strings.Replace(execUser, "k8s.io/v1", "k8s.io/v9", 1), "apiVersion", nil, nil},
		{"a variable that is none", strings.Replace(execUser, "PROFILE", "'A=B'", 1), "variable", nil, nil},
	} {
		_, err := signInWith(t, config(cluster, tt.user), func(o *Options) {
			o.Run = func(context.Context, string, ...string) ([]byte, error) { return tt.out, tt.err }
		})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("%s: what the plugin printed is in the error", tt.name)
		}
	}
}

// The real runner hands the variables to the program.
func TestRunPlugin(t *testing.T) {
	ctx := context.WithValue(context.Background(), execEnvKey{}, []string{"KESTREL_PLUGIN_TEST=yes"})
	out, err := runPlugin(ctx, "/bin/sh", "-c", `printf %s "$KESTREL_PLUGIN_TEST"`)
	if err != nil || string(out) != "yes" {
		t.Errorf("%q %v", out, err)
	}
	if _, err := runPlugin(context.Background(), "/bin/sh", "-c", "head -c 3000000 /dev/zero"); err == nil {
		t.Error("output without a limit")
	}
}

func TestPages(t *testing.T) {
	a := newAPI(t, nil)
	expired := 0
	a.extra["pods"] = func(w httpWriter, r *httpRequest) bool {
		page := func(name, next string) {
			json.NewEncoder(w).Encode(m{"kind": "PodList", "metadata": m{"continue": next}, "items": []any{obj(name, "x", nil)}})
		}
		switch r.URL.Query().Get("continue") {
		case "":
			if r.URL.Query().Get("limit") != "500" {
				t.Errorf("limit %q", r.URL.Query().Get("limit"))
			}
			page("one", "next")
		case "next":
			if expired++; expired == 1 {
				w.WriteHeader(http.StatusGone)
				return true
			}
			page("two", "")
		}
		return true
	}
	c, err := New(context.Background(), options(t, a.url, "https://api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	pods, err := listAll[pod](context.Background(), c, "pods")
	var names []string
	for _, p := range pods {
		names = append(names, p.Metadata.Name)
	}
	if err != nil || strings.Join(names, " ") != "one two" || expired != 2 {
		t.Errorf("%v %v after %d", names, err, expired)
	}

	// The same token again would never end.
	a.extra["nodes"] = func(w httpWriter, _ *httpRequest) bool {
		json.NewEncoder(w).Encode(m{"kind": "NodeList", "metadata": m{"continue": "again"}, "items": []any{}})
		return true
	}
	if _, err := listAll[node](context.Background(), c, "nodes"); err == nil {
		t.Error("a list without end")
	}
}

func TestNoClusterID(t *testing.T) {
	for _, uid := range []string{"", "a/b", "a:b"} {
		a := newAPI(t, map[string][]any{"namespaces": {obj("kube-system", "", m{"uid": uid})}})
		if _, err := New(context.Background(), options(t, a.url, "https://api.example.com")); err == nil {
			t.Errorf("uid %q was accepted", uid)
		}
	}
}

// A kubeconfig that is wrong is not quoted: the wrong part may be a credential.
func TestKubeconfigErrorsQuoteNoCredential(t *testing.T) {
	_, cluster := tlsAPI(t, nil, nil)
	for name, kubeconfig := range map[string]string{
		"not the form":  "users: canary-token-value\n",
		"not base64":    config(cluster, "client-certificate-data: canary-not-base64\nclient-key-data: canary-not-base64"),
		"not one token": config(cluster, `token: "canary with spaces"`),
	} {
		if _, err := signInWith(t, kubeconfig); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
