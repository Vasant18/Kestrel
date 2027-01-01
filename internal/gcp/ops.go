package gcp

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Permission is one operation Kestrel sends and the right it needs.
type Permission struct {
	Operation  string
	Permission string
	For        string
	Optional   string // the flag or command that needs it, when a plain scan does not
}

const (
	optSample = "--sample-data"
	optWatch  = "watch gcp"
)

// operation is one entry of the list of what may be sent. Host and path are
// matched segment by segment; {x} stands for one segment.
type operation struct {
	name, method, host, path string
	permission, purpose      string
	optional                 string
}

func get(name, host, path, permission, purpose string) operation {
	return operation{name: name, method: http.MethodGet, host: host + ".googleapis.com", path: path, permission: permission, purpose: purpose}
}

// readPost is a POST that only reads: Google asks for these with a body.
func readPost(name, host, path, permission, purpose string) operation {
	o := get(name, host, path, permission, purpose)
	o.method = http.MethodPost
	return o
}

const (
	computeProject = "/compute/v1/projects/{project}"
	crm            = "cloudresourcemanager"
)

func compute(name, path, permission, purpose string) operation {
	return get("compute."+name, "compute", computeProject+path, "compute."+permission, purpose)
}

// operations is every call a scan or a watch may make. The role that `kestrel
// permissions gcp` prints comes from this table, and nothing else is sent.
var operations = []operation{
	get("projects.search", crm, "/v3/projects:search", "resourcemanager.projects.get", "find the projects to scan"),
	get("projects.get", crm, "/v3/projects/{project}", "resourcemanager.projects.get", "the project and where it sits"),
	readPost("projects.getIamPolicy", crm, "/v3/projects/{project}:getIamPolicy", "resourcemanager.projects.getIamPolicy", "who can do what in the project"),
	get("folders.get", crm, "/v3/folders/{id}", "resourcemanager.folders.get", "the folders above the project"),
	readPost("folders.getIamPolicy", crm, "/v3/folders/{id}:getIamPolicy", "resourcemanager.folders.getIamPolicy", "rights inherited from folders"),
	get("organizations.get", crm, "/v3/organizations/{id}", "resourcemanager.organizations.get", "the company's domain, to tell its own accounts from others"),
	readPost("organizations.getIamPolicy", crm, "/v3/organizations/{id}:getIamPolicy", "resourcemanager.organizations.getIamPolicy", "rights inherited from the organisation"),

	get("roles.get", "iam", "/v1/roles/{id}", "iam.roles.get", "what a role allows"),
	get("projects.roles.get", "iam", "/v1/projects/{project}/roles/{id}", "iam.roles.get", "what a custom role allows"),
	get("organizations.roles.get", "iam", "/v1/organizations/{id}/roles/{role}", "iam.roles.get", "what a custom role allows"),
	get("serviceAccounts.list", "iam", "/v1/projects/{project}/serviceAccounts", "iam.serviceAccounts.list", "service accounts"),
	get("serviceAccounts.keys.list", "iam", "/v1/projects/{project}/serviceAccounts/{email}/keys", "iam.serviceAccountKeys.list", "keys of service accounts"),
	readPost("serviceAccounts.getIamPolicy", "iam", "/v1/projects/{project}/serviceAccounts/{email}:getIamPolicy", "iam.serviceAccounts.getIamPolicy", "who can act as a service account"),

	compute("projects.get", "", "projects.get", "metadata every instance gets"),
	compute("instances.list", "/aggregated/instances", "instances.list", "virtual machines"),
	compute("networks.list", "/global/networks", "networks.list", "networks"),
	compute("subnetworks.list", "/aggregated/subnetworks", "subnetworks.list", "subnetworks and flow logs"),
	compute("firewalls.list", "/global/firewalls", "firewalls.list", "firewall rules"),
	compute("routes.list", "/global/routes", "routes.list", "routes to the internet"),
	compute("firewallPolicies.list", "/global/firewallPolicies", "firewallPolicies.list", "network firewall policies, which are not judged"),
	compute("regionFirewallPolicies.list", "/regions/{region}/firewallPolicies", "regionFirewallPolicies.list", "regional network firewall policies, which are not judged"),
	compute("forwardingRules.list", "/aggregated/forwardingRules", "forwardingRules.list", "load balancers"),
	compute("globalForwardingRules.list", "/global/forwardingRules", "globalForwardingRules.list", "global load balancers"),
	compute("targetHttpProxies.list", "/aggregated/targetHttpProxies", "targetHttpProxies.list", "load balancer proxies"),
	compute("targetHttpsProxies.list", "/aggregated/targetHttpsProxies", "targetHttpsProxies.list", "load balancer proxies"),
	compute("targetTcpProxies.list", "/aggregated/targetTcpProxies", "targetTcpProxies.list", "load balancer proxies"),
	compute("targetSslProxies.list", "/global/targetSslProxies", "targetSslProxies.list", "load balancer proxies"),
	compute("urlMaps.list", "/aggregated/urlMaps", "urlMaps.list", "where load balancers send requests"),
	compute("backendServices.list", "/aggregated/backendServices", "backendServices.list", "load balancer backends"),
	compute("backendBuckets.list", "/global/backendBuckets", "backendBuckets.list", "buckets behind load balancers"),
	compute("targetPools.list", "/aggregated/targetPools", "targetPools.list", "load balancer backends"),
	compute("targetInstances.list", "/aggregated/targetInstances", "targetInstances.list", "load balancer backends"),
	compute("instanceGroupManagers.list", "/aggregated/instanceGroupManagers", "instanceGroupManagers.list", "instance groups behind load balancers"),
	compute("networkEndpointGroups.list", "/aggregated/networkEndpointGroups", "networkEndpointGroups.list", "serverless backends of load balancers"),
	compute("sslPolicies.list", "/aggregated/sslPolicies", "sslPolicies.list", "TLS versions of load balancers"),
	compute("disks.list", "/aggregated/disks", "disks.list", "disks"),
	compute("snapshots.list", "/global/snapshots", "snapshots.list", "disk snapshots"),
	compute("snapshots.getIamPolicy", "/global/snapshots/{id}/getIamPolicy", "snapshots.getIamPolicy", "who a snapshot is shared with"),
	compute("images.list", "/global/images", "images.list", "images"),
	compute("images.getIamPolicy", "/global/images/{id}/getIamPolicy", "images.getIamPolicy", "who an image is shared with"),

	get("storage.buckets.list", "storage", "/storage/v1/b", "storage.buckets.list", "buckets"),
	get("storage.buckets.getIamPolicy", "storage", "/storage/v1/b/{id}/iam", "storage.buckets.getIamPolicy", "who can use a bucket"),
	{name: "storage.objects.list", method: http.MethodGet, host: "storage.googleapis.com", path: "/storage/v1/b/{id}/o",
		permission: "storage.objects.list", purpose: "choose objects to sample", optional: optSample},
	{name: "storage.objects.get", method: http.MethodGet, host: "storage.googleapis.com", path: "/storage/v1/b/{id}/o/{object}",
		permission: "storage.objects.get", purpose: "read the start of sampled objects", optional: optSample},

	get("sql.instances.list", "sqladmin", "/v1/projects/{project}/instances", "cloudsql.instances.list", "Cloud SQL instances"),
	get("bigquery.datasets.list", "bigquery", "/bigquery/v2/projects/{project}/datasets", "bigquery.datasets.get", "BigQuery datasets"),
	get("bigquery.datasets.get", "bigquery", "/bigquery/v2/projects/{project}/datasets/{id}", "bigquery.datasets.get", "who can use a dataset"),
	get("firestore.databases.list", "firestore", "/v1/projects/{project}/databases", "datastore.databases.list", "Firestore databases"),
	get("spanner.instances.list", "spanner", "/v1/projects/{project}/instances", "spanner.instances.list", "Spanner instances"),
	get("spanner.databases.list", "spanner", "/v1/projects/{project}/instances/{id}/databases", "spanner.databases.list", "Spanner databases"),

	get("container.clusters.list", "container", "/v1/projects/{project}/locations/-/clusters", "container.clusters.list", "GKE clusters"),

	get("run.locations.list", "run", "/v1/projects/{project}/locations", "run.locations.list", "where Cloud Run is"),
	get("run.services.list", "run", "/v2/projects/{project}/locations/{location}/services", "run.services.list", "Cloud Run services"),
	get("run.services.getIamPolicy", "run", "/v2/projects/{project}/locations/{location}/services/{id}:getIamPolicy", "run.services.getIamPolicy", "who can call a service"),
	get("functions.list", "cloudfunctions", "/v2/projects/{project}/locations/-/functions", "cloudfunctions.functions.list", "functions"),
	get("functions.getIamPolicy", "cloudfunctions", "/v2/projects/{project}/locations/{location}/functions/{id}:getIamPolicy", "cloudfunctions.functions.getIamPolicy", "who can call a function"),

	get("artifactregistry.locations.list", "artifactregistry", "/v1/projects/{project}/locations", "artifactregistry.locations.list", "where repositories are"),
	get("artifactregistry.repositories.list", "artifactregistry", "/v1/projects/{project}/locations/{location}/repositories", "artifactregistry.repositories.list", "image and package repositories"),
	get("artifactregistry.repositories.getIamPolicy", "artifactregistry", "/v1/projects/{project}/locations/{location}/repositories/{id}:getIamPolicy", "artifactregistry.repositories.getIamPolicy", "who can use a repository"),

	get("secrets.list", "secretmanager", "/v1/projects/{project}/secrets", "secretmanager.secrets.list", "secrets, never their values"),
	get("secrets.getIamPolicy", "secretmanager", "/v1/projects/{project}/secrets/{id}:getIamPolicy", "secretmanager.secrets.getIamPolicy", "who can read a secret"),

	get("kms.locations.list", "cloudkms", "/v1/projects/{project}/locations", "cloudkms.locations.list", "where keys are"),
	get("kms.keyRings.list", "cloudkms", "/v1/projects/{project}/locations/{location}/keyRings", "cloudkms.keyRings.list", "key rings"),
	get("kms.cryptoKeys.list", "cloudkms", "/v1/projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys", "cloudkms.cryptoKeys.list", "keys and their rotation"),
	get("kms.cryptoKeys.getIamPolicy", "cloudkms", "/v1/projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys/{id}:getIamPolicy", "cloudkms.cryptoKeys.getIamPolicy", "who can use a key"),

	get("pubsub.topics.list", "pubsub", "/v1/projects/{project}/topics", "pubsub.topics.list", "topics"),
	get("pubsub.topics.getIamPolicy", "pubsub", "/v1/projects/{project}/topics/{id}:getIamPolicy", "pubsub.topics.getIamPolicy", "who can publish"),
	get("pubsub.subscriptions.list", "pubsub", "/v1/projects/{project}/subscriptions", "pubsub.subscriptions.list", "subscriptions"),
	get("pubsub.subscriptions.getIamPolicy", "pubsub", "/v1/projects/{project}/subscriptions/{id}:getIamPolicy", "pubsub.subscriptions.getIamPolicy", "who can consume"),

	get("logging.sinks.list", "logging", "/v2/projects/{project}/sinks", "logging.sinks.list", "where logs are exported"),
	{name: "logging.entries.list", method: http.MethodPost, host: "logging.googleapis.com", path: "/v2/entries:list",
		permission: "logging.logEntries.list", purpose: "read the audit log", optional: optWatch}, // a POST that only reads

	get("aiplatform.locations.list", "aiplatform", "/v1/projects/{project}/locations", "aiplatform.locations.list", "where Vertex AI is"),
	{name: "aiplatform.endpoints.list", method: http.MethodGet, host: "{region}-aiplatform.googleapis.com",
		path: "/v1/projects/{project}/locations/{location}/endpoints", permission: "aiplatform.endpoints.list", purpose: "model endpoints"},
	get("notebooks.instances.list", "notebooks", "/v2/projects/{project}/locations/-/instances", "notebooks.instances.list", "Workbench notebooks"),
	get("notebooks.instances.getIamPolicy", "notebooks", "/v2/projects/{project}/locations/{location}/instances/{id}:getIamPolicy", "notebooks.instances.getIamPolicy", "who can use a notebook"),
}

// The requests that get a token. They change nothing and need no permission,
// so they are not part of the role. Only the sign-in code can send them.
const (
	opOAuthToken  = "oauth.token"
	opSTSToken    = "sts.token"
	opImpersonate = "iamcredentials.generateAccessToken"
	opMetadata    = "metadata.token"
	opMetaProject = "metadata.project"
	metadataHost  = "metadata.google.internal"
	metadataBase  = "/computeMetadata/v1/"
)

var signInOperations = []operation{
	{name: opOAuthToken, method: http.MethodPost, host: "{any}.googleapis.com", path: "/token"},
	{name: opOAuthToken, method: http.MethodPost, host: "www.googleapis.com", path: "/oauth2/v4/token"},
	{name: opSTSToken, method: http.MethodPost, host: "{any}.googleapis.com", path: "/v1/token"},
	{name: opImpersonate, method: http.MethodPost, host: "{any}.googleapis.com", path: "/v1/projects/-/serviceAccounts/{email}:generateAccessToken"},
	{name: opMetadata, method: http.MethodGet, host: metadataHost, path: metadataBase + "instance/service-accounts/default/token"},
	{name: opMetaProject, method: http.MethodGet, host: metadataHost, path: metadataBase + "project/project-id"},
}

// An old kind of project id: example.com:name.
var domainProject = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+:[a-z][a-z0-9-]*$`)

var hostLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func hostMatches(pattern, host string) bool {
	switch {
	case strings.HasPrefix(pattern, "{region}-"):
		label, ok := strings.CutSuffix(host, "-"+strings.TrimPrefix(pattern, "{region}-"))
		return ok && hostLabel.MatchString(label)
	case strings.HasPrefix(pattern, "{any}."):
		labels, ok := strings.CutSuffix(host, strings.TrimPrefix(pattern, "{any}"))
		if !ok {
			return false
		}
		for _, l := range strings.Split(labels, ".") {
			if !hostLabel.MatchString(l) {
				return false
			}
		}
		return true
	}
	return host == pattern
}

// pathMatches compares the escaped path, so that "%2F" in an object name stays
// inside its segment. A segment may not hold ":" except where a name can: a
// custom method such as ":access" is asked for that way, even with GET.
func pathMatches(pattern, path string) bool {
	want, have := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(want) != len(have) {
		return false
	}
	for i, w := range want {
		h := have[i]
		if !strings.HasPrefix(w, "{") {
			if h != w {
				return false
			}
			continue
		}
		name, suffix, _ := strings.Cut(w[1:], "}")
		value, ok := strings.CutSuffix(h, suffix)
		if !ok || value == "" || value == "." || value == ".." || strings.EqualFold(value, "%2e") || strings.EqualFold(value, "%2e%2e") {
			return false
		}
		if strings.ContainsRune(value, ':') && name != "object" && (name != "project" || !domainProject.MatchString(value)) {
			return false
		}
	}
	return true
}

// allow checks a request against a list: the method, the host and the path, not
// only the name the caller gives.
func allow(list []operation, name, method, host, path string) error {
	known := false
	for _, o := range list {
		if o.name != name {
			continue
		}
		known = true
		if o.method == method && hostMatches(o.host, host) && pathMatches(o.path, path) {
			return nil
		}
	}
	if !known {
		return errors.New("it is not on the list of allowed operations")
	}
	return fmt.Errorf("%s %s%s is not what the list allows", method, host, path)
}

// Permissions lists what a scan and a watch may call.
func Permissions() []Permission {
	out := make([]Permission, 0, len(operations))
	for _, o := range operations {
		out = append(out, Permission{Operation: o.name, Permission: o.permission, For: o.purpose, Optional: o.optional})
	}
	return out
}

// orgOnly reports the permissions that a custom role of a project can not hold.
func orgOnly(permission string) bool {
	return strings.HasPrefix(permission, "resourcemanager.folders.") || strings.HasPrefix(permission, "resourcemanager.organizations.")
}

// Role is a custom role with what the table needs and no more, in the form
// `gcloud iam roles create --file` takes.
func Role() string {
	needed, optional := map[string]bool{}, map[string]string{}
	for _, o := range operations {
		if o.optional == "" {
			needed[o.permission] = true
		}
	}
	for _, o := range operations {
		if o.optional != "" && !needed[o.permission] {
			optional[o.permission] = o.optional
		}
	}
	var b strings.Builder
	b.WriteString(`# A read-only custom role for Kestrel.
#   gcloud iam roles create kestrelReader --organization=ORGANIZATION_ID --file=kestrel-role.yaml
# For one project use --project=PROJECT_ID and remove the lines marked "organisation only".
# A credential of a user also needs serviceusage.services.use on its quota project.
title: Kestrel reader
description: What Kestrel needs to scan a project.
stage: GA
includedPermissions:
`)
	names := make([]string, 0, len(needed))
	for p := range needed {
		names = append(names, p)
	}
	slices.Sort(names)
	for _, p := range names {
		b.WriteString("- " + p)
		if orgOnly(p) {
			b.WriteString(" # organisation only")
		}
		b.WriteString("\n")
	}
	b.WriteString("# Add these only for what they name.\n")
	names = names[:0]
	for p := range optional {
		names = append(names, p)
	}
	slices.Sort(names)
	for _, p := range names {
		fmt.Fprintf(&b, "# - %s # %s\n", p, optional[p])
	}
	return b.String()
}
