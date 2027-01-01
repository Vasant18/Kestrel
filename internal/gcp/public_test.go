package gcp

// What anyone can use.

import (
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	siteIAM   = "GET storage.googleapis.com/storage/v1/b/demo-public-site/iam"
	secretIAM = "GET secretmanager.googleapis.com/v1/projects/111122223333/secrets/db:getIamPolicy"
	topicIAM  = "GET pubsub.googleapis.com/v1/projects/demo-project/topics/orders:getIamPolicy"
	keyIAM    = "GET cloudkms.googleapis.com/v1/projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k:getIamPolicy"
	accessIAM = "POST " + iamBase + "projects/demo-project/serviceAccounts/" + webAccount + ":getIamPolicy"

	siteNode   = bucketNode + "demo-public-site"
	secretNode = "secret_store:gcp://secretmanager.googleapis.com/projects/111122223333/secrets/db"
	topicNode  = "queue:gcp://pubsub.googleapis.com/projects/demo-project/topics/orders"
	keyNode    = "key:gcp://cloudkms.googleapis.com/projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k"
	everyone   = "identity:gcp:allUsers"
)

func forAnyone(role string) string {
	return `{"bindings":[{"role":"` + role + `","members":["allUsers"]}]}`
}

// Rights that do not read the contents still leave a thing open to anyone.
func TestPublicWithoutReading(t *testing.T) {
	f := NewFake(t)
	f.Set(siteIAM, 200, forAnyone("roles/storage.legacyBucketReader"))
	f.Set("GET "+iamBase+"roles/storage.legacyBucketReader", 200, role("storage.buckets.get", "storage.objects.list"))
	f.Set(topicIAM, 200, forAnyone("roles/pubsub.subscriber"))
	f.Set("GET "+iamBase+"roles/pubsub.subscriber", 200, role("pubsub.topics.attachSubscription", "pubsub.subscriptions.consume"))
	f.Set(keyIAM, 200, forAnyone("roles/cloudkms.signer"))
	f.Set("GET "+iamBase+"roles/cloudkms.signer", 200, role("cloudkms.cryptoKeyVersions.useToSign"))
	g := scanFake(t, f)
	g.has(siteNode, map[string]any{model.PropPublic: true, model.PropGCPPublicWrite: false, model.PropExposed: true})
	reason := model.String(g.node(siteNode).Properties, model.PropExposureReason)
	if !strings.Contains(reason, "list") || strings.Contains(reason, "read") {
		t.Errorf("reason %q", reason)
	}
	g.has(topicNode, map[string]any{model.PropPublic: true})
	g.has(keyNode, map[string]any{model.PropPublic: true})
	// Names are not contents.
	for _, typ := range []model.EdgeType{model.EdgeCanRead, model.EdgeCanWrite} {
		for _, to := range g.edges(everyone, typ) {
			if to == siteNode || to == keyNode || to == topicNode {
				t.Errorf("anyone: %s %s", typ, to)
			}
		}
	}
	// What can be read is said.
	g = scanFake(t, NewFake(t))
	if reason := model.String(g.node(siteNode).Properties, model.PropExposureReason); !strings.Contains(reason, "read") {
		t.Errorf("reason %q", reason)
	}
}

// A role that was not read may give anyone anything.
func TestUnreadRoleForAnyone(t *testing.T) {
	const custom = "projects/demo-project/roles/unread"
	f := NewFake(t)
	for _, key := range []string{siteIAM, secretIAM, topicIAM, keyIAM, accessIAM} {
		f.Set(key, 200, forAnyone(custom))
	}
	f.Set("GET bigquery.googleapis.com/bigquery/v2/projects/demo-project/datasets/analytics", 200,
		`{"access":[{"role":"`+custom+`","iamMember":"allUsers"}]}`)
	g := scanFake(t, f)
	if g.Complete {
		t.Error("the scan says it is complete")
	}
	g.has(siteNode, map[string]any{model.PropPublic: nil, model.PropGCPPublicWrite: nil, model.PropExposed: nil, model.PropExposureReason: nil})
	for _, id := range []string{secretNode, topicNode, keyNode,
		"database:gcp://bigquery.googleapis.com/projects/demo-project/datasets/analytics"} {
		g.has(id, map[string]any{model.PropPublic: nil})
	}
	g.has(saNode+webAccount, map[string]any{model.PropAssumableByAnyone: nil})

	// What a role that was read gives stays known beside the one that was not.
	f = NewFake(t)
	f.Set(siteIAM, 200, `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]},{"role":"`+custom+`","members":["allUsers"]}]}`)
	scanFake(t, f).has(siteNode, map[string]any{model.PropPublic: true, model.PropExposed: true, model.PropGCPPublicWrite: nil})

	// A role that shows an account does not let anyone act as it.
	f = NewFake(t)
	f.Set(accessIAM, 200, forAnyone("roles/iam.serviceAccountViewer"))
	f.Set("GET "+iamBase+"roles/iam.serviceAccountViewer", 200, role("iam.serviceAccounts.get"))
	scanFake(t, f).has(saNode+webAccount, map[string]any{model.PropAssumableByAnyone: false})
}

func TestProjectMetadataSecrets(t *testing.T) {
	f := NewFake(t)
	f.Set("GET "+c, 200, `{"commonInstanceMetadata":{"items":[{"key":"db-password","value":"`+fakePassword+`"},
		{"key":"startup-script","value":"export API_TOKEN=`+fakeToken+`\n"},{"key":"ssh-keys","value":"a:ssh-ed25519 AAAAexample"}]}}`)
	g := scanFake(t, f)
	want := []string{model.SecretNodeID(projectNode, "API_TOKEN"), model.SecretNodeID(projectNode, "db-password")}
	got := g.edges(projectNode, model.EdgeHasSecret)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("secrets of the project: %q", got)
	}
	for _, n := range g.Nodes {
		for _, v := range n.Properties {
			if s, ok := v.(string); ok && strings.Contains(s, "not-a-real-") {
				t.Errorf("%s holds a value", n.ID)
			}
		}
	}
}

func TestBooleanMetadata(t *testing.T) {
	for value, want := range map[string]bool{
		"TRUE": true, "true": true, "True": true, "Y": true, "y": true, "Yes": true, "yes": true, "1": true,
		"FALSE": false, "N": false, "No": false, "0": false, "": false, "on": false, "yess": false,
	} {
		if got := isTrue(value); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

// Without uniform access the bucket's own list opens its names, and the list
// for new objects opens reading.
func TestOldObjectPermissions(t *testing.T) {
	for name, test := range map[string]struct{ acl, says, never string }{
		"the bucket's list": {`"acl":[{"entity":"allUsers","role":"READER"}]`, "list", "read"},
		"new objects":       {`"defaultObjectAcl":[{"entity":"allUsers","role":"READER"}]`, "read", "list"},
	} {
		f := NewFake(t)
		f.Set("GET storage.googleapis.com/storage/v1/b", 200, items(`{"name":"demo-public-site",`+test.acl+`}`))
		f.Set(siteIAM, 200, `{}`)
		g := scanFake(t, f)
		g.has(siteNode, map[string]any{model.PropPublic: true, model.PropGCPPublicWrite: false, model.PropExposed: true})
		reason := model.String(g.node(siteNode).Properties, model.PropExposureReason)
		if !strings.Contains(reason, test.says) || strings.Contains(reason, test.never) {
			t.Errorf("%s: reason %q", name, reason)
		}
	}
}

// Anyone may be given a role on the project too, and it then reaches every
// resource in it.
func TestUnreadRoleForAnyoneOnTheProject(t *testing.T) {
	f := NewFake(t)
	f.Set("POST "+crmBase+"projects/demo-project:getIamPolicy", 200, forAnyone("projects/demo-project/roles/unread"))
	f.Set(siteIAM, 200, `{}`)
	g := scanFake(t, f)
	g.has(siteNode, map[string]any{model.PropPublic: nil, model.PropGCPPublicWrite: nil, model.PropExposed: nil})
	for _, id := range []string{secretNode, topicNode, keyNode} {
		g.has(id, map[string]any{model.PropPublic: nil})
	}
	g.has(saNode+webAccount, map[string]any{model.PropAssumableByAnyone: nil})
}
