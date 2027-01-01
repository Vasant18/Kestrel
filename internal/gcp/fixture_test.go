package gcp

// The fixture: a project with a public bucket, and an instance on the internet
// whose service account can read a private one.

import (
	"encoding/json"
	"strings"
)

const (
	webAccount     = "web@demo-project.iam.gserviceaccount.com"
	defaultAccount = "111122223333-compute@developer.gserviceaccount.com"
)

// Made up values that look like secrets.
var (
	fakeKeyID    = "AKIA" + "IOSFODNN7EXAMPLE"
	fakePassword = "not-a-real-" + "password-value"
	fakeToken    = "not-a-real-" + "token-value"
)

const (
	c       = "compute.googleapis.com/compute/v1/projects/demo-project"
	self    = "https://www.googleapis.com/compute/v1/projects/demo-project"
	crmBase = "cloudresourcemanager.googleapis.com/v3/"
	iamBase = "iam.googleapis.com/v1/"
)

func scoped_(scope, field, items string) string {
	return `{"items":{"` + scope + `":{"` + field + `":[` + items + `]}}}`
}

func items(list ...string) string { return `{"items":[` + strings.Join(list, ",") + `]}` }

// role answers roles.get.
func role(permissions ...string) string {
	b, _ := json.Marshal(map[string]any{"includedPermissions": permissions})
	return string(b)
}

var fixture = map[string]string{
	"GET " + crmBase + "projects/demo-project": `{"name":"projects/111122223333","projectId":"demo-project","parent":"folders/222233334444","state":"ACTIVE","displayName":"Demo","labels":{"env":"test"},"createTime":"2025-01-02T03:04:05Z"}`,
	"POST " + crmBase + "projects/demo-project:getIamPolicy": `{"version":3,"bindings":[
		{"role":"roles/owner","members":["user:owner@example.com"]},
		{"role":"roles/editor","members":["serviceAccount:` + defaultAccount + `","serviceAccount:111122223333@cloudservices.gserviceaccount.com"]},
		{"role":"roles/viewer","members":["user:someone@gmail.com"]},
		{"role":"roles/iam.serviceAccountUser","members":["user:dev@example.com"]}],
		"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`,
	"GET " + crmBase + "organizations/333344445555":               `{"displayName":"example.com"}`,
	"GET " + crmBase + "folders/222233334444":                     `{"parent":"organizations/333344445555"}`,
	"POST " + crmBase + "folders/222233334444:getIamPolicy":       `{}`,
	"POST " + crmBase + "organizations/333344445555:getIamPolicy": `{"bindings":[{"role":"roles/resourcemanager.organizationViewer","members":["group:staff@example.com"]}]}`,
	"GET " + iamBase + "roles/resourcemanager.organizationViewer": role("resourcemanager.organizations.get"),
	"GET " + iamBase + "roles/owner":                              role("resourcemanager.projects.setIamPolicy", "resourcemanager.projects.delete", "iam.serviceAccounts.actAs", "storage.objects.get", "storage.objects.create", "storage.buckets.setIamPolicy", "secretmanager.versions.access"),
	"GET " + iamBase + "roles/editor":                             role("iam.serviceAccounts.actAs", "compute.instances.create", "compute.instances.setMetadata", "storage.objects.get", "storage.objects.create"),
	"GET " + iamBase + "roles/viewer":                             role("compute.instances.list", "storage.buckets.list"),
	"GET " + iamBase + "roles/iam.serviceAccountUser":             role("iam.serviceAccounts.actAs"),
	"GET " + iamBase + "roles/iam.workloadIdentityUser":           role("iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"),
	"GET " + iamBase + "roles/storage.objectViewer":               role("storage.objects.get", "storage.objects.list"),
	"GET " + iamBase + "roles/secretmanager.secretAccessor":       role("secretmanager.versions.access"),
	"GET " + iamBase + "roles/run.invoker":                        role("run.routes.invoke"),

	"GET " + iamBase + "projects/demo-project/serviceAccounts":                                      `{"accounts":[{"email":"` + webAccount + `"},{"email":"` + defaultAccount + `"}]}`,
	"GET " + iamBase + "projects/demo-project/serviceAccounts/" + webAccount + "/keys":              `{"keys":[{"name":"projects/demo-project/serviceAccounts/` + webAccount + `/keys/0123456789abcdef","validAfterTime":"2025-01-01T00:00:00Z","validBeforeTime":"9999-12-31T23:59:59Z"}]}`,
	"GET " + iamBase + "projects/demo-project/serviceAccounts/" + defaultAccount + "/keys":          `{}`,
	"POST " + iamBase + "projects/demo-project/serviceAccounts/" + webAccount + ":getIamPolicy":     `{"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["serviceAccount:demo-project.svc.id.goog[shop/api]"]}]}`,
	"POST " + iamBase + "projects/demo-project/serviceAccounts/" + defaultAccount + ":getIamPolicy": `{}`,

	"GET " + c: `{"commonInstanceMetadata":{"items":[{"key":"ssh-keys","value":"alice:ssh-ed25519 AAAAexample alice@example.com"}]}}`,
	"GET " + c + "/aggregated/instances": scoped_("zones/us-central1-a", "instances", `{"name":"web-1","zone":"`+self+`/zones/us-central1-a","status":"RUNNING","creationTimestamp":"2025-03-04T05:06:07.000-07:00",
		"tags":{"items":["web"]},
		"networkInterfaces":[{"network":"`+self+`/global/networks/default","networkIP":"10.0.0.2","accessConfigs":[{"natIP":"203.0.113.10"}]}],
		"serviceAccounts":[{"email":"`+webAccount+`","scopes":["https://www.googleapis.com/auth/cloud-platform"]}],
		"shieldedInstanceConfig":{"enableVtpm":true,"enableIntegrityMonitoring":true},
		"metadata":{"items":[{"key":"serial-port-enable","value":"TRUE"},{"key":"db-password","value":"`+fakePassword+`"},
			{"key":"startup-script","value":"#!/bin/sh\nexport API_TOKEN='`+fakeToken+`'\nexport AWS_ACCESS_KEY_ID=`+fakeKeyID+`\n"},
			{"key":"created-by","value":"projects/111122223333/zones/us-central1-a/instanceGroupManagers/web-mig"}]}},
		{"name":"batch-1","zone":"`+self+`/zones/us-central1-a","status":"RUNNING",
		"networkInterfaces":[{"network":"`+self+`/global/networks/default","networkIP":"10.0.0.3"}],
		"serviceAccounts":[{"email":"`+defaultAccount+`","scopes":["https://www.googleapis.com/auth/devstorage.read_only","https://www.googleapis.com/auth/logging.write"]}]}`),
	"GET " + c + "/global/networks":        items(`{"name":"default","selfLink":"` + self + `/global/networks/default","autoCreateSubnetworks":true}`),
	"GET " + c + "/aggregated/subnetworks": scoped_("regions/us-central1", "subnetworks", `{"name":"default","selfLink":"`+self+`/regions/us-central1/subnetworks/default","network":"`+self+`/global/networks/default","region":"`+self+`/regions/us-central1"}`),
	"GET " + c + "/global/firewalls": items(
		`{"name":"allow-web","network":"`+self+`/global/networks/default","direction":"INGRESS","priority":1000,"sourceRanges":["0.0.0.0/0"],"targetTags":["web"],"allowed":[{"IPProtocol":"tcp","ports":["80","443"]}]}`,
		`{"name":"default-allow-ssh","network":"`+self+`/global/networks/default","direction":"INGRESS","priority":65534,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}`,
		`{"name":"default-allow-internal","network":"`+self+`/global/networks/default","direction":"INGRESS","priority":65534,"sourceRanges":["10.128.0.0/9"],"allowed":[{"IPProtocol":"tcp"}]}`),
	"GET " + c + "/global/routes":                        items(`{"network":"` + self + `/global/networks/default","destRange":"0.0.0.0/0","nextHopGateway":"` + self + `/global/gateways/default-internet-gateway"}`),
	"GET " + c + "/global/firewallPolicies":              `{}`,
	"GET " + c + "/regions/us-central1/firewallPolicies": `{}`,

	"GET " + c + "/aggregated/forwardingRules":       `{}`,
	"GET " + c + "/global/forwardingRules":           items(`{"name":"web-https","selfLink":"` + self + `/global/forwardingRules/web-https","IPAddress":"198.51.100.20","IPProtocol":"TCP","portRange":"443-443","loadBalancingScheme":"EXTERNAL_MANAGED","target":"` + self + `/global/targetHttpsProxies/web-proxy"}`),
	"GET " + c + "/aggregated/targetHttpProxies":     `{}`,
	"GET " + c + "/aggregated/targetHttpsProxies":    scoped_("global", "targetHttpsProxies", `{"selfLink":"`+self+`/global/targetHttpsProxies/web-proxy","urlMap":"`+self+`/global/urlMaps/web-map"}`),
	"GET " + c + "/aggregated/targetTcpProxies":      `{}`,
	"GET " + c + "/global/targetSslProxies":          `{}`,
	"GET " + c + "/aggregated/urlMaps":               scoped_("global", "urlMaps", `{"selfLink":"`+self+`/global/urlMaps/web-map","defaultService":"`+self+`/global/backendServices/web-backend"}`),
	"GET " + c + "/aggregated/backendServices":       scoped_("global", "backendServices", `{"selfLink":"`+self+`/global/backendServices/web-backend","backends":[{"group":"`+self+`/zones/us-central1-a/instanceGroups/web-mig"}]}`),
	"GET " + c + "/global/backendBuckets":            `{}`,
	"GET " + c + "/aggregated/targetPools":           `{}`,
	"GET " + c + "/aggregated/targetInstances":       `{}`,
	"GET " + c + "/aggregated/instanceGroupManagers": scoped_("zones/us-central1-a", "instanceGroupManagers", `{"selfLink":"`+self+`/zones/us-central1-a/instanceGroupManagers/web-mig","instanceGroup":"`+self+`/zones/us-central1-a/instanceGroups/web-mig"}`),
	"GET " + c + "/aggregated/networkEndpointGroups": `{}`,
	"GET " + c + "/aggregated/sslPolicies":           `{}`,

	"GET " + c + "/aggregated/disks":                      scoped_("zones/us-central1-a", "disks", `{"name":"web-1","selfLink":"`+self+`/zones/us-central1-a/disks/web-1","zone":"`+self+`/zones/us-central1-a"}`),
	"GET " + c + "/global/snapshots":                      items(`{"name":"nightly","selfLink":"` + self + `/global/snapshots/nightly"}`),
	"GET " + c + "/global/snapshots/nightly/getIamPolicy": `{}`,
	"GET " + c + "/global/images":                         items(`{"name":"golden","selfLink":"` + self + `/global/images/golden"}`),
	"GET " + c + "/global/images/golden/getIamPolicy":     `{"bindings":[{"role":"roles/compute.imageUser","members":["allAuthenticatedUsers"]}]}`,
	"GET " + iamBase + "roles/compute.imageUser":          role("compute.images.useReadOnly"),

	"GET storage.googleapis.com/storage/v1/b": items(
		`{"name":"demo-public-site","location":"US","iamConfiguration":{"publicAccessPrevention":"inherited","uniformBucketLevelAccess":{"enabled":true}}}`,
		`{"name":"demo-private-data","location":"US-CENTRAL1","iamConfiguration":{"publicAccessPrevention":"enforced","uniformBucketLevelAccess":{"enabled":true}},"versioning":{"enabled":true},"logging":{"logBucket":"demo-logs"},"encryption":{"defaultKmsKeyName":"projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k"}}`),
	"GET storage.googleapis.com/storage/v1/b/demo-public-site/iam":                           `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`,
	"GET storage.googleapis.com/storage/v1/b/demo-private-data/iam":                          `{"bindings":[{"role":"roles/storage.objectViewer","members":["serviceAccount:` + webAccount + `"]}]}`,
	"GET storage.googleapis.com/storage/v1/b/demo-public-site/o":                             `{"items":[{"name":"index.html","size":"20","contentType":"text/html"}]}`,
	"GET storage.googleapis.com/storage/v1/b/demo-private-data/o":                            `{"items":[{"name":"backups/server key.pem","size":"200","contentType":"application/octet-stream"}]}`,
	"GET storage.googleapis.com/storage/v1/b/demo-public-site/o/index.html":                  `<html>hello</html>`,
	"GET storage.googleapis.com/storage/v1/b/demo-private-data/o/backups%2Fserver%20key.pem": "-----BEGIN " + "PRIVATE KEY-----\nnot-a-key\n-----END " + "PRIVATE KEY-----\n",

	"GET sqladmin.googleapis.com/v1/projects/demo-project/instances":                   items(`{"name":"orders","region":"us-central1","databaseVersion":"POSTGRES_15","instanceType":"CLOUD_SQL_INSTANCE","ipAddresses":[{"type":"PRIMARY","ipAddress":"198.51.100.30"}],"settings":{"ipConfiguration":{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0"}],"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED"},"backupConfiguration":{"enabled":false}}}`),
	"GET bigquery.googleapis.com/bigquery/v2/projects/demo-project/datasets":           `{"datasets":[{"datasetReference":{"datasetId":"analytics"}}]}`,
	"GET bigquery.googleapis.com/bigquery/v2/projects/demo-project/datasets/analytics": `{"location":"US","creationTime":"1735689600000","access":[{"role":"OWNER","specialGroup":"projectOwners"},{"role":"READER","specialGroup":"allAuthenticatedUsers"}]}`,
	"GET " + iamBase + "roles/bigquery.dataOwner":                                      role("bigquery.tables.getData", "bigquery.tables.updateData", "bigquery.datasets.setIamPolicy"),
	"GET " + iamBase + "roles/bigquery.dataViewer":                                     role("bigquery.tables.getData"),
	"GET firestore.googleapis.com/v1/projects/demo-project/databases":                  `{"databases":[{"name":"projects/demo-project/databases/(default)","locationId":"nam5"}]}`,
	"GET spanner.googleapis.com/v1/projects/demo-project/instances":                    `{"instances":[{"name":"projects/demo-project/instances/ledger"}]}`,
	"GET spanner.googleapis.com/v1/projects/demo-project/instances/ledger/databases":   `{"databases":[{"name":"projects/demo-project/instances/ledger/databases/books","enableDropProtection":true}]}`,

	"GET container.googleapis.com/v1/projects/demo-project/locations/-/clusters": `{"clusters":[{"name":"prod","location":"us-central1","endpoint":"198.51.100.40","status":"RUNNING",
		"workloadIdentityConfig":{"workloadPool":"demo-project.svc.id.goog"},"legacyAbac":{},"loggingService":"logging.googleapis.com/kubernetes",
		"releaseChannel":{"channel":"REGULAR"},"masterAuth":{"clientCertificateConfig":{}},
		"nodePools":[{"config":{"serviceAccount":"default","workloadMetadataConfig":{"mode":"GKE_METADATA"}},"management":{"autoUpgrade":true,"autoRepair":true}}]}]}`,

	"GET run.googleapis.com/v1/projects/demo-project/locations": `{"locations":[{"locationId":"us-central1"}]}`,
	"GET run.googleapis.com/v2/projects/demo-project/locations/us-central1/services": `{"services":[{"name":"projects/demo-project/locations/us-central1/services/api","ingress":"INGRESS_TRAFFIC_ALL",
		"template":{"containers":[{"image":"us-docker.pkg.dev/demo-project/app/api:1.0","env":[{"name":"DB_PASSWORD","value":"` + "not-a-real-" + `run-secret"},{"name":"FROM_STORE","valueSource":{"secretKeyRef":{"secret":"s"}}}]}]}}]}`,
	"GET run.googleapis.com/v2/projects/demo-project/locations/us-central1/services/api:getIamPolicy": `{"bindings":[{"role":"roles/run.invoker","members":["allUsers"]}]}`,
	"GET cloudfunctions.googleapis.com/v2/projects/demo-project/locations/-/functions": `{"functions":[{"name":"projects/demo-project/locations/us-central1/functions/thumb","environment":"GEN_1",
		"buildConfig":{"runtime":"python312"},"serviceConfig":{"serviceAccountEmail":"` + webAccount + `","ingressSettings":"ALLOW_ALL","securityLevel":"SECURE_OPTIONAL","environmentVariables":{"MODE":"fast"}}}]}`,
	"GET cloudfunctions.googleapis.com/v2/projects/demo-project/locations/us-central1/functions/thumb:getIamPolicy": `{}`,

	"GET artifactregistry.googleapis.com/v1/projects/demo-project/locations":                                  `{"locations":[{"locationId":"us"}]}`,
	"GET artifactregistry.googleapis.com/v1/projects/demo-project/locations/us/repositories":                  `{"repositories":[{"name":"projects/demo-project/locations/us/repositories/app","format":"DOCKER","vulnerabilityScanningConfig":{"enablementState":"SCANNING_DISABLED"}}]}`,
	"GET artifactregistry.googleapis.com/v1/projects/demo-project/locations/us/repositories/app:getIamPolicy": `{}`,

	"GET secretmanager.googleapis.com/v1/projects/demo-project/secrets":                 `{"secrets":[{"name":"projects/111122223333/secrets/db","replication":{"automatic":{}}}]}`,
	"GET secretmanager.googleapis.com/v1/projects/111122223333/secrets/db:getIamPolicy": `{"bindings":[{"role":"roles/secretmanager.secretAccessor","members":["serviceAccount:` + webAccount + `"]}]}`,

	"GET cloudkms.googleapis.com/v1/projects/demo-project/locations":                                                  `{"locations":[{"locationId":"us-central1"}]}`,
	"GET cloudkms.googleapis.com/v1/projects/demo-project/locations/us-central1/keyRings":                             `{"keyRings":[{"name":"projects/demo-project/locations/us-central1/keyRings/r"}]}`,
	"GET cloudkms.googleapis.com/v1/projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys":                `{"cryptoKeys":[{"name":"projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k","purpose":"ENCRYPT_DECRYPT"}]}`,
	"GET cloudkms.googleapis.com/v1/projects/demo-project/locations/us-central1/keyRings/r/cryptoKeys/k:getIamPolicy": `{}`,

	"GET pubsub.googleapis.com/v1/projects/demo-project/topics":                            `{"topics":[{"name":"projects/demo-project/topics/orders"}]}`,
	"GET pubsub.googleapis.com/v1/projects/demo-project/topics/orders:getIamPolicy":        `{}`,
	"GET pubsub.googleapis.com/v1/projects/demo-project/subscriptions":                     `{"subscriptions":[{"name":"projects/demo-project/subscriptions/worker","pushConfig":{"pushEndpoint":"http://example.com/hook"}}]}`,
	"GET pubsub.googleapis.com/v1/projects/demo-project/subscriptions/worker:getIamPolicy": `{}`,

	"GET logging.googleapis.com/v2/projects/demo-project/sinks": `{"sinks":[{"name":"_Default","destination":"logging.googleapis.com/projects/demo-project/locations/global/buckets/_Default","filter":"severity>=ERROR"}]}`,

	"GET aiplatform.googleapis.com/v1/projects/demo-project/locations":                                         `{"locations":[{"locationId":"us-central1"}]}`,
	"GET us-central1-aiplatform.googleapis.com/v1/projects/demo-project/locations/us-central1/endpoints":       `{"endpoints":[{"name":"projects/111122223333/locations/us-central1/endpoints/9","displayName":"classifier"}]}`,
	"GET notebooks.googleapis.com/v2/projects/demo-project/locations/-/instances":                              `{"instances":[{"name":"projects/demo-project/locations/us-central1-a/instances/lab","state":"ACTIVE","gceSetup":{"serviceAccounts":[{"email":"` + defaultAccount + `"}]}}]}`,
	"GET notebooks.googleapis.com/v2/projects/demo-project/locations/us-central1-a/instances/lab:getIamPolicy": `{}`,
}
