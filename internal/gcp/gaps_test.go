package gcp

import (
	"context"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const denied = `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Permission denied"}}`

func disabled(consumer string) string {
	return `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"API has not been used","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","domain":"googleapis.com","metadata":{"service":"x.googleapis.com","consumer":"` + consumer + `"}}]}}`
}

// A service that is off has nothing to read. A denial is a gap, and what it
// hides stays unknown.
func TestDisabledAndDenied(t *testing.T) {
	f := NewFake(t)
	off := disabled("projects/111122223333")
	for _, key := range []string{
		"GET pubsub.googleapis.com/v1/projects/demo-project/topics",
		"GET pubsub.googleapis.com/v1/projects/demo-project/subscriptions",
		"GET run.googleapis.com/v1/projects/demo-project/locations",
		"GET spanner.googleapis.com/v1/projects/demo-project/instances",
	} {
		f.Set(key, 403, off)
	}
	g := scanFake(t, f)
	if len(g.Warnings) != 0 || !g.Complete {
		t.Errorf("disabled services: %q", g.Warnings)
	}

	// Off in the project the call is counted against says nothing about this one.
	f.Set("GET pubsub.googleapis.com/v1/projects/demo-project/topics", 403, disabled("projects/999999999999"))
	g = scanFake(t, f)
	if !warned(g.Warnings, "pubsub.topics.list", "quota project") {
		t.Errorf("another consumer: %q", g.Warnings)
	}

	f = NewFake(t)
	f.Set("GET storage.googleapis.com/storage/v1/b/demo-public-site/iam", 403, denied)
	f.Set("GET "+c+"/global/firewalls", 403, denied)
	f.Set("GET secretmanager.googleapis.com/v1/projects/111122223333/secrets/db:getIamPolicy", 403, denied)
	f.Set("GET run.googleapis.com/v2/projects/demo-project/locations/us-central1/services/api:getIamPolicy", 403, denied)
	f.Set("GET "+c, 403, denied)
	g = scanFake(t, f)
	for _, w := range [][]string{
		{"storage.buckets.getIamPolicy", "denied", "demo-public-site"}, {"compute.firewalls.list", "denied"},
		{"secretmanager.secrets.getIamPolicy", "denied"}, {"run.services.getIamPolicy", "denied"}, {"compute.projects.get", "denied"},
	} {
		if !warned(g.Warnings, w...) {
			t.Errorf("no warning with %q in %q", w, g.Warnings)
		}
	}
	if g.Complete {
		t.Error("the scan says it is complete")
	}
	g.has(bucketNode+"demo-public-site", map[string]any{model.PropPublic: nil, model.PropExposed: nil, model.PropGCPPublicWrite: nil})
	g.has(machineNode+"web-1", map[string]any{model.PropExposed: nil, model.PropOpenPorts: nil, model.PropGCPSerialPort: true, model.PropGCPOSLogin: nil})
	// An instance without a public address is not reachable whatever the rules.
	g.has(machineNode+"batch-1", map[string]any{model.PropExposed: false})
	g.has("secret_store:gcp://secretmanager.googleapis.com/projects/111122223333/secrets/db", map[string]any{model.PropPublic: nil})
	g.has("workload:gcp://run.googleapis.com/projects/demo-project/locations/us-central1/services/api", map[string]any{model.PropPublic: nil, model.PropExposed: nil})
	g.has(projectNode, map[string]any{model.PropGCPProjectSSHKeys: nil})
}

// Without the policies above the project, "no" is not known about anyone.
func TestUnreadPoliciesAbove(t *testing.T) {
	for name, key := range map[string]string{
		"organisation": "POST " + crmBase + "organizations/333344445555:getIamPolicy",
		"folder":       "GET " + crmBase + "folders/222233334444",
		"role":         "GET " + iamBase + "roles/viewer",
	} {
		f := NewFake(t)
		f.Set(key, 403, denied)
		g := scanFake(t, f)
		if g.Complete {
			t.Errorf("%s: the scan says it is complete", name)
		}
		if name == "role" {
			// What the holder of the unread role can do is not known.
			g.has("identity:gcp:user:someone@gmail.com", map[string]any{model.PropAdmin: nil, model.PropEscalates: nil})
			g.has(saNode+webAccount, map[string]any{model.PropAdmin: false})
			continue
		}
		g.has(saNode+webAccount, map[string]any{model.PropAdmin: nil, model.PropEscalates: nil})
		g.has("identity:gcp:user:owner@example.com", map[string]any{model.PropAdmin: true})
		g.has(projectNode, map[string]any{model.PropGCPConsumerMembers: 1})
	}

	f := NewFake(t)
	f.Set("POST "+crmBase+"projects/demo-project:getIamPolicy", 403, disabled("projects/111122223333"))
	g := scanFake(t, f)
	if !warned(g.Warnings, "resourcemanager.projects.getIamPolicy", "not turned on") {
		t.Errorf("warnings %q", g.Warnings)
	}
	g.has(saNode+webAccount, map[string]any{model.PropAdmin: nil})
	g.has(projectNode, map[string]any{model.PropGCPConsumerMembers: nil, model.PropGCPDataAccessLogs: nil})
}

// A login that is refused everything gives no scan, so that the last one is
// kept. One answer makes it a scan with warnings.
func TestNothingCanBeRead(t *testing.T) {
	f := NewFake(t)
	for key := range fixture {
		f.Set(key, 403, denied)
	}
	col, err := New(context.Background(), f.Options(t))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := col.Scan(context.Background())
	if scan != nil || err == nil || !strings.Contains(err.Error(), "can read nothing") {
		t.Fatalf("scan %v, error %v", scan, err)
	}
	// Services that are off answer nothing either.
	f.Set("GET pubsub.googleapis.com/v1/projects/demo-project/topics", 403, disabled("projects/111122223333"))
	if scan, err := col.Scan(context.Background()); scan != nil || err == nil {
		t.Fatalf("scan %v, error %v", scan, err)
	}

	f.Set("GET storage.googleapis.com/storage/v1/b", 200, fixture["GET storage.googleapis.com/storage/v1/b"])
	scan, err = col.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if scan.Complete || len(scan.Warnings) < 10 {
		t.Errorf("complete %v, %d warnings", scan.Complete, len(scan.Warnings))
	}
	graphOf{t, scan}.node(bucketNode + "demo-private-data")
}
