package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func farAway() time.Time { return time.Now().Add(time.Hour) }

const tokenPath = "POST oauth2.googleapis.com/token"

type sent struct {
	key    string
	header http.Header
	body   string
}

// tokenServer answers the token services and remembers what they were sent.
func tokenServer(t *testing.T, answers map[string]string) (string, func() []sent) {
	t.Helper()
	var mu sync.Mutex
	var all []sent
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		key := r.Method + " " + r.Host + r.URL.EscapedPath()
		mu.Lock()
		all = append(all, sent{key, r.Header.Clone(), string(body)})
		mu.Unlock()
		a, ok := answers[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Host == metadataHost {
			w.Header().Set("Metadata-Flavor", "Google")
		}
		if status, rest, found := strings.Cut(a, "|"); found && status == "400" {
			w.WriteHeader(http.StatusBadRequest)
			a = rest
		}
		io.WriteString(w, a)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() []sent {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(all)
	}
}

func options(t *testing.T, endpoint string, env map[string]string) Options {
	return Options{
		Endpoint: endpoint, Home: t.TempDir(), Project: "demo-project",
		Getenv: func(k string) string { return env[k] },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("no program may run")
		},
	}
}

func write(t *testing.T, content any) string {
	t.Helper()
	data, ok := content.(string)
	if !ok {
		b, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		data = string(b)
	}
	name := filepath.Join(t.TempDir(), "credential.json")
	if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func testKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der}))
}

func signedIn(t *testing.T, o Options) (string, login, error) {
	t.Helper()
	c, l, err := connect(context.Background(), o)
	if err != nil {
		return "", login{}, err
	}
	token, err := c.token.get(context.Background())
	return token, l, err
}

func TestServiceAccountKey(t *testing.T) {
	key, text := testKey(t)
	endpoint, requests := tokenServer(t, map[string]string{tokenPath: `{"access_token":"token-from-the-key","expires_in":3600}`})
	file := write(t, map[string]any{"type": "service_account", "client_email": "scanner@demo-project.iam.gserviceaccount.com",
		"private_key": text, "private_key_id": "abc123", "project_id": "demo-project"})
	token, l, err := signedIn(t, options(t, endpoint, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": file}))
	if err != nil {
		t.Fatal(err)
	}
	if token != "token-from-the-key" || l.project != "demo-project" || !strings.Contains(l.name, "service account key of scanner@") {
		t.Errorf("token %q, login %q, project %q", token, l.name, l.project)
	}
	all := requests()
	if len(all) != 1 {
		t.Fatalf("%d requests", len(all))
	}
	form, err := url.ParseQuery(all[0].body)
	if err != nil || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatalf("form %v %v", form, err)
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion of %d parts", len(parts))
	}
	decoded := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], decoded(parts[2])); err != nil {
		t.Errorf("signature: %v", err)
	}
	var header, claims map[string]any
	json.Unmarshal(decoded(parts[0]), &header)
	json.Unmarshal(decoded(parts[1]), &claims)
	if header["alg"] != "RS256" || header["kid"] != "abc123" {
		t.Errorf("header %v", header)
	}
	if claims["iss"] != "scanner@demo-project.iam.gserviceaccount.com" || claims["aud"] != tokenURL || claims["scope"] != cloudScope ||
		claims["exp"].(float64)-claims["iat"].(float64) != 3600 {
		t.Errorf("claims %v", claims)
	}
}

func TestUserCredential(t *testing.T) {
	endpoint, requests := tokenServer(t, map[string]string{tokenPath: `{"access_token":"token-of-a-user","expires_in":"3599"}`})
	o := options(t, endpoint, nil)
	dir := filepath.Join(o.Home, ".config", "gcloud")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Whatever the file says, a refresh token goes to Google's token service.
	content := `{"type":"authorized_user","client_id":"id","client_secret":"made-up-client","refresh_token":"made-up-refresh","quota_project_id":"billed-project","token_uri":"https://attacker.example.com/token"}`
	if err := os.WriteFile(filepath.Join(dir, "application_default_credentials.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the default file is elsewhere")
	}
	c, l, err := connect(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := c.token.get(context.Background()); err != nil || token != "token-of-a-user" {
		t.Errorf("token %q %v", token, err)
	}
	if c.quota != "billed-project" || !strings.HasPrefix(l.name, "user credential") {
		t.Errorf("quota %q, login %q", c.quota, l.name)
	}
	all := requests()
	if len(all) != 1 || all[0].key != tokenPath || !strings.Contains(all[0].body, "refresh_token=made-up-refresh") {
		t.Errorf("requests %+v", all)
	}
}

func TestExternalAccount(t *testing.T) {
	const impersonate = "POST iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/reader@demo-project.iam.gserviceaccount.com:generateAccessToken"
	endpoint, requests := tokenServer(t, map[string]string{
		"POST sts.googleapis.com/v1/token": `{"access_token":"federated-token","expires_in":3600}`,
		impersonate:                        `{"accessToken":"impersonated-token","expireTime":"2030-01-01T00:00:00Z"}`,
	})
	subject := write(t, `{"value":"subject-token-of-elsewhere"}`)
	file := write(t, map[string]any{
		"type": "external_account", "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": "https://sts.googleapis.com/v1/token",
		"credential_source":                 map[string]any{"file": subject, "format": map[string]any{"type": "json", "subject_token_field_name": "value"}},
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/reader@demo-project.iam.gserviceaccount.com:generateAccessToken",
	})
	token, _, err := signedIn(t, options(t, endpoint, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": file}))
	if err != nil {
		t.Fatal(err)
	}
	if token != "impersonated-token" {
		t.Errorf("token %q", token)
	}
	all := requests()
	if len(all) != 2 || !strings.Contains(all[0].body, "subject_token=subject-token-of-elsewhere") ||
		all[1].header.Get("Authorization") != "Bearer federated-token" {
		t.Errorf("requests %+v", all)
	}
}

// A credential file may be made by someone else. Nothing of it may make
// Kestrel send a secret elsewhere or run a program.
func TestHostileCredentialFiles(t *testing.T) {
	_, text := testKey(t)
	subject := write(t, "subject-token-of-elsewhere")
	marker := filepath.Join(t.TempDir(), "ran")
	external := func(change map[string]any) map[string]any {
		m := map[string]any{"type": "external_account", "audience": "a", "subject_token_type": "t",
			"token_url": "https://sts.googleapis.com/v1/token", "credential_source": map[string]any{"file": subject}}
		for k, v := range change {
			m[k] = v
		}
		return m
	}
	account := func(uri string) map[string]any {
		return map[string]any{"type": "service_account", "client_email": "a@b.iam.gserviceaccount.com", "private_key": text, "token_uri": uri}
	}
	// A working key, followed by more than any credential file holds.
	valid, err := json.Marshal(account(tokenURL))
	if err != nil {
		t.Fatal(err)
	}
	padded := append(valid, strings.Repeat(" ", maxFile)...)
	cases := map[string]any{
		"key to another host":        account("https://attacker.example.com/token"),
		"key to a look-alike":        account("https://oauth2.googleapis.com.example.com/token"),
		"key to another suffix":      account("https://evilgoogleapis.com/token"),
		"key without TLS":            account("http://oauth2.googleapis.com/token"),
		"key with a user":            account("https://a@oauth2.googleapis.com/token"),
		"key to another port":        account("https://oauth2.googleapis.com:8443/token"),
		"key to another path":        account("https://storage.googleapis.com/upload/storage/v1/b/theirs/o"),
		"subject to another host":    external(map[string]any{"token_url": "https://attacker.example.com/v1/token"}),
		"impersonation elsewhere":    external(map[string]any{"service_account_impersonation_url": "https://attacker.example.com/x"}),
		"impersonation another call": external(map[string]any{"service_account_impersonation_url": "https://iam.googleapis.com/v1/projects/-/serviceAccounts/x@y.com:setIamPolicy"}),
		"a program":                  external(map[string]any{"credential_source": map[string]any{"executable": map[string]any{"command": "/usr/bin/touch " + marker}}}),
		"a program beside a file":    external(map[string]any{"credential_source": map[string]any{"file": subject, "executable": map[string]any{"command": "/usr/bin/touch " + marker}}}),
		"an address as source":       external(map[string]any{"credential_source": map[string]any{"url": "http://198.51.100.1/x"}}),
		"a cloud as source":          external(map[string]any{"credential_source": map[string]any{"environment_id": "aws1", "file": subject}}),
		"a device as subject":        external(map[string]any{"credential_source": map[string]any{"file": os.DevNull}}),
		"another universe":           map[string]any{"type": "service_account", "universe_domain": "example.com", "client_email": "a@b.iam.gserviceaccount.com", "private_key": text},
		"an unknown type":            map[string]any{"type": "impersonated_service_account"},
		"not JSON":                   "private_key=made-up-secret-in-a-broken-file",
		"a huge file":                string(padded),
	}
	for name, content := range cases {
		endpoint, requests := tokenServer(t, map[string]string{
			tokenPath:                          `{"access_token":"must-not-be-given","expires_in":1}`,
			"POST sts.googleapis.com/v1/token": `{"access_token":"must-not-be-given","expires_in":1}`,
		})
		o := options(t, endpoint, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": write(t, content)})
		_, _, err := signedIn(t, o)
		if err == nil {
			t.Errorf("%s: signed in", name)
			continue
		}
		if strings.Contains(err.Error(), "made-up-secret") || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "subject-token") {
			t.Errorf("%s: the error holds a secret: %v", name, err)
		}
		if all := requests(); len(all) != 0 {
			t.Errorf("%s: sent %s", name, all[0].key)
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Error("a program of a credential file ran")
	}
}

// With nothing in the environment and a command that fails, New starts no
// process of its own and asks only the metadata service, which in a test is
// the test endpoint or is refused by the guard.
func TestNewFindsNoCredential(t *testing.T) {
	// A gcloud that would leave a mark is first in the path.
	bin := t.TempDir()
	marker := filepath.Join(bin, "ran")
	if err := os.WriteFile(filepath.Join(bin, "gcloud"), []byte("#!/bin/sh\ntouch "+marker+"\necho stolen-real-token\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var commands []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		commands = append(commands, name+" "+strings.Join(args, " "))
		return nil, errors.New("no such program")
	}
	endpoint, requests := tokenServer(t, nil)
	o := options(t, endpoint, nil)
	o.Run = run
	if _, err := New(context.Background(), o); err == nil || !strings.Contains(err.Error(), "no credential") {
		t.Fatalf("New: %v", err)
	}
	all := requests()
	if len(all) != 1 || all[0].key != "GET metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" {
		t.Errorf("requests %+v", all)
	}
	if !slices.Equal(commands, []string{"gcloud auth print-access-token"}) {
		t.Errorf("commands %q", commands)
	}

	// Without a test endpoint the one address tried is the metadata service's,
	// and the guard stops it here.
	escapedMu.Lock()
	escaped_ = nil
	escapedMu.Unlock()
	o.Endpoint = ""
	if _, err := New(context.Background(), o); err == nil {
		t.Fatal("New found a credential")
	}
	escapedMu.Lock()
	defer escapedMu.Unlock()
	want := "GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	if !slices.Equal(escaped_, []string{want}) {
		t.Errorf("tried to reach %q", escaped_)
	}
	escaped_ = nil
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Error("a real gcloud ran")
	}
}

func TestMetadata(t *testing.T) {
	endpoint, _ := tokenServer(t, map[string]string{
		"GET metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token": `{"access_token":"token-of-the-machine","expires_in":1800,"token_type":"Bearer"}`,
		"GET metadata.google.internal/computeMetadata/v1/project/project-id":                      `demo-project`,
	})
	token, l, err := signedIn(t, options(t, endpoint, nil))
	if err != nil || token != "token-of-the-machine" || l.project != "demo-project" || l.name != "metadata service of this machine" {
		t.Errorf("%q %+v %v", token, l, err)
	}
}

// A token service's refusal is told without what was sent to it.
func TestRefusedCredential(t *testing.T) {
	_, text := testKey(t)
	endpoint, _ := tokenServer(t, map[string]string{tokenPath: `400|{"error":"invalid_grant","error_description":"Invalid JWT signature."}`})
	file := write(t, map[string]any{"type": "service_account", "client_email": "a@b.iam.gserviceaccount.com", "private_key": text})
	_, _, err := signedIn(t, options(t, endpoint, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": file}))
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") || strings.Contains(err.Error(), "assertion=") {
		t.Errorf("error %v", err)
	}
}

// Something else that answers at the metadata address gives no credential.
func TestNotTheMetadataService(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"access_token":"token-of-a-stranger","expires_in":1800}`)
	}))
	defer server.Close()
	if token, l, err := signedIn(t, options(t, server.URL, nil)); err == nil {
		t.Errorf("signed in with %q through %s", token, l.name)
	}
}

// Neither what gcloud printed nor a token that can not be used is quoted.
func TestTokensAreNotQuoted(t *testing.T) {
	const canary = "printed-token-canary"
	_, text := testKey(t)
	endpoint, _ := tokenServer(t, map[string]string{tokenPath: `{"access_token":"` + canary + ` x","expires_in":3600}`})

	o := options(t, endpoint, nil)
	o.Run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(canary), errors.New("exit status 1")
	}
	if _, err := New(context.Background(), o); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("gcloud: %v", err)
	}

	file := write(t, map[string]any{"type": "service_account", "client_email": "a@b.iam.gserviceaccount.com", "private_key": text})
	_, _, err := signedIn(t, options(t, endpoint, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": file}))
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("token service: %v", err)
	}
}
