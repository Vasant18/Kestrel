package gcp

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Every operation of a scan is a GET, or one of the POSTs that only read.
func TestOperationsOnlyRead(t *testing.T) {
	posts := []string{
		"projects.getIamPolicy", "folders.getIamPolicy", "organizations.getIamPolicy",
		"serviceAccounts.getIamPolicy", "logging.entries.list",
	}
	for _, o := range operations {
		switch o.method {
		case http.MethodGet:
		case http.MethodPost:
			if !slices.Contains(posts, o.name) {
				t.Errorf("%s is a POST that is not listed as a read", o.name)
			}
		default:
			t.Errorf("%s uses %s", o.name, o.method)
		}
		verb := o.permission[strings.LastIndexByte(o.permission, '.')+1:]
		if !slices.Contains([]string{"get", "list", "getIamPolicy"}, verb) {
			t.Errorf("%s needs %s, which is not a right to read", o.name, o.permission)
		}
		if o.purpose == "" || !strings.HasSuffix(o.host, ".googleapis.com") {
			t.Errorf("%s: host %s, purpose %q", o.name, o.host, o.purpose)
		}
		if strings.HasSuffix(o.path, ":access") || strings.Contains(o.path, "/versions") {
			t.Errorf("%s asks for a secret's value", o.name)
		}
	}
}

func TestGate(t *testing.T) {
	const crm = "cloudresourcemanager.googleapis.com"
	const sm = "secretmanager.googleapis.com"
	const storage = "storage.googleapis.com"
	for _, test := range []struct {
		op, method, host, path string
		want                   bool
	}{
		{"projects.get", "GET", crm, "/v3/projects/demo", true},
		{"projects.get", "DELETE", crm, "/v3/projects/demo", false},
		{"projects.get", "POST", crm, "/v3/projects/demo", false},
		{"projects.get", "GET", "attacker.example.com", "/v3/projects/demo", false},
		{"projects.get", "GET", crm + ".example.com", "/v3/projects/demo", false},
		{"projects.get", "GET", crm, "/v3/projects/demo:getAncestry", false},
		{"projects.get", "GET", crm, "/v3/projects/..", false},
		{"projects.get", "GET", crm, "/v3/projects/%2e%2e", false},
		{"projects.get", "GET", crm, "/v3/projects/a/b", false},
		{"projects.getIamPolicy", "POST", crm, "/v3/projects/demo:getIamPolicy", true},
		{"projects.getIamPolicy", "POST", crm, "/v3/projects/demo:setIamPolicy", false},
		{"projects.setIamPolicy", "POST", crm, "/v3/projects/demo:setIamPolicy", false},
		{"logging.entries.list", "POST", "logging.googleapis.com", "/v2/entries:list", true},
		{"logging.entries.list", "POST", "logging.googleapis.com", "/v2/entries:write", false},
		{"secrets.list", "GET", sm, "/v1/projects/demo/secrets", true},
		{"secrets.list", "GET", sm, "/v1/projects/demo/secrets/db/versions/latest:access", false},
		// A custom method is asked for with a colon, even with GET.
		{"secrets.getIamPolicy", "GET", sm, "/v1/projects/demo/secrets/db/versions/1:getIamPolicy", false},
		{"secrets.getIamPolicy", "GET", sm, "/v1/projects/demo/secrets/db:access:getIamPolicy", false},
		{"storage.objects.get", "GET", storage, "/storage/v1/b/x/o/a%2Fb:c", true},
		{"storage.objects.get", "GET", storage, "/storage/v1/b/x/o/a/b", false},
		{"storage.objects.get", "GET", storage, "/storage/v1/b/x/o/..", false},
		{"storage.buckets.list", "PUT", storage, "/storage/v1/b", false},
		{"aiplatform.endpoints.list", "GET", "us-central1-aiplatform.googleapis.com", "/v1/projects/p/locations/us-central1/endpoints", true},
		{"aiplatform.endpoints.list", "GET", "evil.example.com/x-aiplatform.googleapis.com", "/v1/projects/p/locations/us-central1/endpoints", false},
		{"aiplatform.endpoints.list", "GET", "a.b-aiplatform.googleapis.com", "/v1/projects/p/locations/us-central1/endpoints", false},
		{"compute.instances.list", "GET", "compute.googleapis.com", "/compute/v1/projects/p/zones/z/instances/i/serialPort", false},
	} {
		err := allow(operations, test.op, test.method, test.host, test.path)
		if (err == nil) != test.want {
			t.Errorf("%s %s %s%s: %v", test.op, test.method, test.host, test.path, err)
		}
	}
}

// The gate is what stands between a request and the network: the client must
// use it for the address a request really goes to.
func TestClientSendsOnlyWhatIsListed(t *testing.T) {
	fake := NewFake(t)
	c, err := newClient(fake.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.token = &tokenSource{now: accessToken{value: testToken, expires: farAway()}}
	ctx := context.Background()
	if _, err := c.send(ctx, "secrets.list", "GET", "secretmanager.googleapis.com", "/v1/projects/p/secrets/s/versions/1:access", nil, nil, nil); err == nil {
		t.Error("a secret's value could be asked for")
	}
	r, err := c.request(ctx, "GET", "cloudresourcemanager.googleapis.com", "/v3/projects/demo-project", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.URL.Scheme, r.URL.Host = "https", "attacker.example.com"
	if _, _, err := c.api.Do(ctx, "projects.get", r, nil); err == nil || !strings.Contains(err.Error(), "not the test endpoint") {
		t.Error("a request left the test endpoint")
	}
	// The sign-in requests are not part of the scan's list, and the other way round.
	if _, err := c.send(ctx, opMetadata, "GET", metadataHost, metadataBase+"instance/service-accounts/default/token", nil, nil, nil); err == nil {
		t.Error("the scan client asked the metadata service")
	}
	if seen := fake.Seen(); len(seen) != 0 {
		t.Errorf("sent %q", seen)
	}

	// Without a test endpoint the address must be the service's own.
	real, err := newClient("")
	if err != nil {
		t.Fatal(err)
	}
	real.token = c.token
	q, err := real.request(ctx, "GET", "cloudresourcemanager.googleapis.com", "/v3/projects/demo-project", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.URL.Host = "attacker.example.com"
	if _, _, err := real.api.Do(ctx, "projects.get", q, nil); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Errorf("another address than the host: %v", err)
	}
	q, _ = real.request(ctx, "GET", "cloudresourcemanager.googleapis.com", "/v3/projects/demo-project", nil, nil)
	q.URL.Scheme = "http"
	if _, _, err := real.api.Do(ctx, "projects.get", q, nil); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Errorf("without TLS: %v", err)
	}
}

func TestEndpointMustBeThisMachine(t *testing.T) {
	for _, address := range []string{"http://attacker.example.com", "https://198.51.100.1", "ftp://127.0.0.1", "http://u:p@127.0.0.1"} {
		if _, err := newClient(address); err == nil {
			t.Errorf("%s was accepted", address)
		}
	}
}

func TestRole(t *testing.T) {
	text := Role()
	for _, o := range operations {
		if !strings.Contains(text, o.permission) {
			t.Errorf("the role lacks %s", o.permission)
		}
		line := "\n- " + o.permission
		if o.optional == "" && !strings.Contains(text, line+"\n") && !strings.Contains(text, line+" #") {
			t.Errorf("%s is not in the role", o.permission)
		}
		if o.optional != "" && strings.Contains(text, line+"\n") {
			t.Errorf("%s is in the role though only %s needs it", o.permission, o.optional)
		}
	}
	for _, never := range []string{"versions.access", "setIamPolicy", ".create", ".delete", ".update", "getSerialPortOutput", "storage.objects.get\n"} {
		if strings.Contains(text, never) {
			t.Errorf("the role holds %q", never)
		}
	}
	if !strings.Contains(text, "- resourcemanager.folders.get # organisation only") {
		t.Error("the organisation permissions are not marked")
	}
	if len(Permissions()) != len(operations) {
		t.Errorf("%d permissions for %d operations", len(Permissions()), len(operations))
	}
}
