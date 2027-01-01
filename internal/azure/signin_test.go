package azure_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/azure"
)

type ran struct {
	calls [][]string
	out   string
	err   error
}

func (r *ran) run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	return []byte(r.out), r.err
}

// With nothing in the environment the Azure CLI is asked, through Run and no
// other way.
func TestNewStartsNoProcessOfItsOwn(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "started")
	script := "#!/bin/sh\n: > " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, "az"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("HOME", t.TempDir())
	r := &ran{err: errors.New("no")}
	f := newFake(t)
	_, err := azure.New(context.Background(), azure.Options{Getenv: env(nil), Home: t.TempDir(), Run: r.run, Endpoint: f.server.URL})
	if err == nil {
		t.Fatal("signed in with nothing")
	}
	want := []string{"az", "account", "get-access-token", "--resource", "https://management.azure.com/", "-o", "json"}
	if len(r.calls) != 1 || !slices.Equal(r.calls[0], want) {
		t.Errorf("ran %q", r.calls)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a program was started")
	}
	if len(f.requests()) != 0 {
		t.Errorf("sent %q", f.requests())
	}
}

func TestAzureCLI(t *testing.T) {
	r := &ran{out: `{"accessToken":"` + token + `","expires_on":4102444800,"subscription":"` + sub + `","tenant":"` + tenant + `"}`}
	f := newFake(t)
	c, err := azure.New(context.Background(), azure.Options{Getenv: env(nil), Home: t.TempDir(), Run: r.run, Endpoint: f.server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if c.Source().ID != sub || !strings.Contains(c.Credential(), "Azure CLI") || strings.Contains(c.Credential(), token) {
		t.Errorf("%+v %q", c.Source(), c.Credential())
	}
	if len(r.calls) != 1 {
		t.Errorf("the token was asked for %d times", len(r.calls))
	}

	// A subscription that is named goes to the CLI, and only if it is an id.
	for given, passed := range map[string]bool{sub: true, "--output=x": false} {
		r.calls = nil
		azure.New(context.Background(), azure.Options{Subscription: given, Getenv: env(nil), Run: r.run, Endpoint: f.server.URL})
		if got := slices.Contains(r.calls[0], "--subscription"); got != passed || slices.Contains(r.calls[0], "--output=x") {
			t.Errorf("%q: ran %q", given, r.calls)
		}
	}
}

func TestSignInOrder(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	if err := os.WriteFile(file, []byte("an-assertion-from-the-platform\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": webClient, "AZURE_SUBSCRIPTION_ID": sub}
	with := func(more map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range []map[string]string{base, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	for _, c := range []struct {
		name     string
		env      map[string]string
		identity bool
		want     string
		asked    string
	}{
		{"secret first", with(map[string]string{"AZURE_CLIENT_SECRET": clientSecret, "AZURE_FEDERATED_TOKEN_FILE": file}), true,
			"client secret from the environment", "POST login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"},
		{"federated token", with(map[string]string{"AZURE_FEDERATED_TOKEN_FILE": file}), false,
			"federated token file from the environment", "POST login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"},
		{"machine identity", with(nil), true, "managed identity", "GET 169.254.169.254/metadata/identity/oauth2/token"},
		{"app identity", with(map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1:41999/msi/token", "IDENTITY_HEADER": "h"}), true,
			"managed identity", "GET 127.0.0.1:41999/msi/token"},
		{"US government", with(map[string]string{"AZURE_CLIENT_SECRET": clientSecret, "AZURE_AUTHORITY_HOST": "https://login.microsoftonline.us/"}), false,
			"client secret from the environment", "POST login.microsoftonline.us/" + tenant + "/oauth2/v2.0/token"},
	} {
		f := newFake(t)
		r := &ran{err: errors.New("no")}
		got, err := azure.New(context.Background(), azure.Options{Getenv: env(c.env), ManagedIdentity: c.identity, Run: r.run, Endpoint: f.server.URL})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got.Credential() != c.want || f.requests()[0] != c.asked {
			t.Errorf("%s: %q, asked %q", c.name, got.Credential(), f.requests()[0])
		}
		if len(r.calls) != 0 {
			t.Errorf("%s: ran %q", c.name, r.calls)
		}
	}
}

// Without the option the machine's identity is not asked for.
func TestManagedIdentityOnlyWhenAsked(t *testing.T) {
	f := newFake(t)
	r := &ran{err: errors.New("no")}
	azure.New(context.Background(), azure.Options{Getenv: env(map[string]string{"AZURE_CLIENT_ID": webClient,
		"IDENTITY_ENDPOINT": "http://127.0.0.1:41999/msi/token", "IDENTITY_HEADER": "h"}), Run: r.run, Endpoint: f.server.URL})
	if len(f.requests()) != 0 || len(r.calls) != 1 {
		t.Errorf("sent %q, ran %q", f.requests(), r.calls)
	}
}

// A credential that is set and refused ends the sign-in, and the secret is not
// in what is said about it.
func TestRefusedSecret(t *testing.T) {
	// One too short for the fetch client to take out by itself.
	for _, secret := range []string{clientSecret, "not-real-" + "pw1"} {
		f := newFake(t)
		server := newFailing(t, `{"error":"invalid_client","error_description":"the secret `+secret+` is wrong"}`)
		r := &ran{}
		o := f.options(t)
		o.Endpoint, o.Run = server, r.run
		o.Getenv = env(map[string]string{"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": webClient, "AZURE_CLIENT_SECRET": secret})
		_, err := azure.New(context.Background(), o)
		if err == nil {
			t.Fatal("signed in")
		}
		if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "invalid_client") {
			t.Error(err)
		}
		if len(r.calls) != 0 {
			t.Error("went on to the CLI")
		}
	}
}

func TestBadSettings(t *testing.T) {
	f := newFake(t)
	for name, change := range map[string]func(*azure.Options){
		"endpoint elsewhere": func(o *azure.Options) { o.Endpoint = "http://192.0.2.1:1" },
		"unknown cloud":      func(o *azure.Options) { o.Cloud = "Elsewhere" },
		"not a subscription": func(o *azure.Options) { o.Subscription = "../x" },
		"identity elsewhere": func(o *azure.Options) {
			o.ManagedIdentity = true
			o.Getenv = env(map[string]string{"IDENTITY_ENDPOINT": "http://192.0.2.1/msi/token", "IDENTITY_HEADER": "h"})
		},
		"a tenant that is a path": func(o *azure.Options) {
			o.Getenv = env(map[string]string{"AZURE_TENANT_ID": "a/../b", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "d"})
		},
	} {
		o := f.options(t)
		change(&o)
		_, err := azure.New(context.Background(), o)
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if name == "identity elsewhere" && !strings.Contains(err.Error(), "IDENTITY_ENDPOINT") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSubscriptions(t *testing.T) {
	f := newFake(t)
	all, err := azure.Subscriptions(context.Background(), f.options(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != sub || all[0].Kind != "azure" || all[0].Label != "example" {
		t.Errorf("%+v", all)
	}
	// With none named, the only one there is is taken.
	o := f.options(t)
	o.Getenv = env(map[string]string{"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": webClient, "AZURE_CLIENT_SECRET": clientSecret})
	c, err := azure.New(context.Background(), o)
	if err != nil || c.Source().ID != sub {
		t.Fatal(err)
	}
}

// The token is for the resource manager: a link to the next page that leads
// elsewhere is not followed.
func TestNextPageOnAnotherHost(t *testing.T) {
	for _, link := range []string{"https://evil.example.com/steal", "http://management.azure.com/x",
		"https://management.azure.com/subscriptions/" + sub + "/providers/Microsoft.Compute/virtualMachines"} {
		f := newFake(t)
		key := strings.ToLower(subPath + "/providers/Microsoft.Compute/disks")
		f.answers[key] = `{"value":[],"nextLink":"` + link + `"}`
		scan := scanOf(t, f, nil)
		if scan.Complete {
			t.Errorf("%s: complete", link)
		}
		for _, r := range f.requests() {
			if strings.Contains(r, "evil") || strings.Contains(r, "steal") || r == "GET management.azure.com/x" {
				t.Errorf("followed to %s", r)
			}
		}
	}
}

func TestNextPage(t *testing.T) {
	f := newFake(t)
	key := strings.ToLower(subPath + "/providers/Microsoft.Compute/snapshots")
	f.answers[key] = `{"value":[],"nextLink":"https://management.azure.com` + subPath + `/providers/Microsoft.Compute/snapshots?page=2"}`
	// The fake answers both pages alike, so the second names itself again.
	scan := scanOf(t, f, nil)
	n := 0
	for _, r := range f.requests() {
		if strings.HasSuffix(r, "/Microsoft.Compute/snapshots") {
			n++
		}
	}
	if n != 2 || scan.Complete {
		t.Errorf("%d pages, complete %v", n, scan.Complete)
	}
}

func TestEvents(t *testing.T) {
	f := newFake(t)
	entry := func(id, at, status, category, operation, caller, claims string) string {
		return `{"eventDataId":"` + id + `","eventTimestamp":"` + at + `","caller":"` + caller + `","operationName":{"value":"` + operation +
			`"},"status":{"value":"` + status + `"},"category":{"value":"` + category + `"},"resourceId":"` + nsgNIC +
			`","httpRequest":{"clientIpAddress":"198.51.100.7"},"claims":{` + claims + `}}`
	}
	now := time.Now().UTC().Format(time.RFC3339)
	person := `"http://schemas.microsoft.com/identity/claims/objectidentifier":"` + ownerUser + `","http://schemas.microsoft.com/claims/authnmethodsreferences":"pwd,mfa"`
	f.answers[strings.ToLower(subPath+"/providers/Microsoft.Insights/eventtypes/management/values")] = values(
		entry("2", now, "Failed", "Administrative", "Microsoft.Authorization/roleAssignments/write", "a@example.com", person),
		entry("1", "2026-01-01T00:00:00.5Z", "Succeeded", "Policy", "Microsoft.Authorization/policies/audit/action", pipeline, `"idtyp":"app"`),
		entry("3", now, "Started", "Administrative", "Microsoft.Network/networkSecurityGroups/write", "a@example.com", person),
		entry("4", now, "Succeeded", "ServiceHealth", "Microsoft.Health/x", "a@example.com", person),
	)
	c, err := azure.New(context.Background(), f.options(t))
	if err != nil {
		t.Fatal(err)
	}
	events, warnings, err := c.Events(context.Background(), time.Now().Add(-time.Hour))
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	if len(events) != 2 {
		t.Fatalf("%d events", len(events))
	}
	first, second := events[0], events[1]
	if first.ID != "1" || first.ActorKind != "service_account" || first.Actor != pipeline || first.MFA != nil ||
		first.Action != "microsoft.authorization:policies/audit/action" {
		t.Errorf("%+v", first)
	}
	if second.Actor != "identity:azure:"+ownerUser || second.ActorKind != "user" || second.MFA == nil || !*second.MFA ||
		second.Succeeded == nil || *second.Succeeded || second.SourceAddress != "198.51.100.7" ||
		second.Action != "microsoft.authorization:roleassignments/write" || second.Target != strings.ToLower(nsgNIC) ||
		second.Account != sub || second.Provider != "azure" {
		t.Errorf("%+v", second)
	}

	// The log keeps 90 days.
	_, warnings, err = c.Events(context.Background(), time.Now().AddDate(-1, 0, 0))
	if err != nil || len(warnings) != 1 {
		t.Error(err, warnings)
	}
	f.status[strings.ToLower(subPath+"/providers/Microsoft.Insights/eventtypes/management/values")] = http.StatusForbidden
	if _, _, err := c.Events(context.Background(), time.Now().Add(-time.Hour)); err == nil {
		t.Error("a denied log is no error")
	}
}

// Neither what az printed nor what the sign-in service answered is quoted.
func TestSignInAnswersAreNotQuoted(t *testing.T) {
	const canary = "printed-token-canary"
	for _, r := range []*ran{{out: canary, err: errors.New("exit status 1")}, {out: canary}} {
		f := newFake(t)
		_, err := azure.New(context.Background(), azure.Options{Getenv: env(nil), Home: t.TempDir(), Run: r.run, Endpoint: f.server.URL})
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("az: %v", err)
		}
	}

	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"token":"` + canary + `"}`))
	}))
	t.Cleanup(service.Close)
	f := newFake(t)
	o := f.options(t)
	o.Endpoint, o.Run = service.URL, (&ran{}).run
	o.Getenv = env(map[string]string{"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": webClient, "AZURE_CLIENT_SECRET": clientSecret})
	if _, err := azure.New(context.Background(), o); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("sign-in service: %v", err)
	}
}
