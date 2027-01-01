package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAdmissionRefusesHalfAnAnswer(t *testing.T) {
	x := file(t, "x", "not a certificate")
	for name, args := range map[string][]string{
		"no certificate":         {},
		"no key":                 {"--tls-cert", x},
		"not a certificate":      {"--tls-cert", x, "--tls-key", x},
		"mode":                   {"--mode", "loud", "--tls-cert", x, "--tls-key", x},
		"image without manifest": {"--image", "k", "--tls-cert", x, "--tls-key", x},
		"manifest without image": {"--manifest"},
		"manifest with rules":    {"--manifest", "--image", "k", "--rules", x},
		"half a certificate":     {"--manifest", "--image", "k", "--tls-cert", x},
		"namespace":              {"--manifest", "--image", "k", "--namespace", "kube-system"},
	} {
		got := kestrel(t, nil, append([]string{"admission"}, args...)...)
		if got.code != exitError || got.stdout != "" || !strings.Contains(got.stderr, "kestrel: ") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The webhook runs with the certificate its own manifest makes, and refuses a
// privileged pod.
func TestAdmissionRunsFromItsManifest(t *testing.T) {
	made := kestrel(t, nil, "admission", "--manifest", "--image", "kestrel:test", "--mode", "deny", "--cluster", "c1")
	if made.code != exitOK || !strings.Contains(made.stderr, "private key") || !strings.Contains(made.stdout, "--cluster") {
		t.Fatalf("%+v", made)
	}
	part := func(name string) string {
		m := regexp.MustCompile(regexp.QuoteMeta(name) + `: "?([A-Za-z0-9+/=]+)`).FindStringSubmatch(made.stdout)
		if m == nil {
			t.Fatalf("no %s in the manifest", name)
		}
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	cert, key := file(t, "tls.crt", part("tls.crt")), file(t, "tls.key", part("tls.key"))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var errs safeBuffer
	a := app{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &errs, getenv: func(string) string { return "" }}
	go func() {
		done <- a.run(ctx, []string{"admission", "--mode", "deny", "--listen", address, "--tls-cert", cert, "--tls-key", key})
	}()
	defer func() {
		cancel()
		if code := <-done; code != exitOK {
			t.Errorf("exit %d: %s", code, errs.String())
		}
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(part("caBundle"))) {
		t.Fatal("the authority can not be read")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "kestrel-admission.kestrel-system.svc"},
	}}
	review := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","namespace":"shop","operation":"CREATE",` +
		`"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"shop"},"spec":{"containers":[{"name":"c","image":"i","securityContext":{"privileged":true}}]}}}}`
	var answer []byte
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		resp, err := client.Post("https://"+address+"/validate", "application/json", strings.NewReader(review))
		if err == nil {
			answer, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%v: %s", err, errs.String())
		}
	}
	if !bytes.Contains(answer, []byte(`"allowed":false`)) || !bytes.Contains(answer, []byte("KUBE-")) {
		t.Errorf("%s", answer)
	}
}

// Every provider is reached through the address and the environment it is given,
// and what it refuses is an error that holds no secret.
func TestProvidersThatRefuse(t *testing.T) {
	var asked int
	refuse := newRefusingServer(t, &asked)
	env := map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": canary, "AWS_REGION": "eu-west-1",
		"AZURE_CLIENT_ID": "11111111-2222-3333-4444-555555555555", "AZURE_CLIENT_SECRET": canary, "AZURE_TENANT_ID": "11111111-2222-3333-4444-555555555556",
		"GOOGLE_CLOUD_PROJECT": "demo-project",
	}
	a := app{endpoint: refuse, getenv: func(k string) string { return env[k] }}
	a.exec = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name != "gcloud" {
			t.Errorf("ran %s", name)
		}
		return []byte(canary + "\n"), nil
	}
	for _, p := range providers[1:] {
		for _, command := range []string{"scan", "watch"} {
			asked = 0
			args := []string{command, p.name, "--db", filepath.Join(t.TempDir(), "k.db")}
			if command == "watch" {
				args = append(args, "--once")
			}
			if p.name == "azure" {
				args = append(args, "--subscription", "11111111-2222-3333-4444-555555555557")
			}
			got := kestrelIn(t, a, args...)
			if got.code != exitError || strings.Contains(got.stdout+got.stderr, canary) {
				t.Errorf("%s %s: %+v", command, p.name, got)
			}
			if asked == 0 {
				t.Errorf("%s %s: the provider was not asked: %s", command, p.name, got.stderr)
			}
		}
	}
}

// Tools often write a certificate and its key to one file.
func TestAdmissionTakesOneFileForBoth(t *testing.T) {
	made := kestrel(t, nil, "admission", "--manifest", "--image", "kestrel:test")
	pem := func(name string) string {
		m := regexp.MustCompile(regexp.QuoteMeta(name) + `: "?([A-Za-z0-9+/=]+)`).FindStringSubmatch(made.stdout)
		if m == nil {
			t.Fatalf("no %s in the manifest", name)
		}
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	both, ca := file(t, "both.pem", pem("tls.crt")+pem("tls.key")), file(t, "ca.pem", pem("caBundle"))
	args := []string{"admission", "--manifest", "--image", "kestrel:test", "--tls-ca", ca, "--tls-cert", both, "--tls-key"}
	if got := kestrel(t, nil, append(args, both)...); got.code != exitOK || !strings.Contains(got.stdout, "tls.key") {
		t.Errorf("%d %s", got.code, got.stderr)
	}
	got := kestrel(t, nil, append(args, filepath.Join(t.TempDir(), "none"))...)
	if got.code != exitError || got.stdout != "" || !strings.Contains(got.stderr, "the certificate: ") {
		t.Errorf("no such file: %+v", got)
	}
}
