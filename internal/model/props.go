package model

const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityUnknown  = "UNKNOWN"
)

// SeverityRank orders severities; a higher rank is worse.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// Property names that several collectors share. A name used by one provider only
// is in its own props_<provider>.go. Every name is registered with its kind; see
// registry.go. Leave a property out when its value is not known.
const (
	// Any resource.
	PropStub       = "stub"        // bool, named by this source but not read by it
	PropProvider   = "provider"    // string, the source kind: aws, azure, gcp, kubernetes, docker, host
	PropAccount    = "account"     // string, account, subscription, project or cluster id
	PropRegion     = "region"      // string
	PropNativeType = "native_type" // string, what the provider calls it: AWS::S3::Bucket
	PropStatus     = "status"      // string, as the provider writes it, in lower case
	PropRunning    = "running"     // bool
	PropTags       = "tags"        // list of "key=value"
	PropCreatedAt  = "created_at"  // time
	PropLastUsedAt = "last_used_at"
	PropAISystem   = "ai" // bool, belongs to an AI service or runs AI software

	// Reachability. Exposed means from any address on the internet.
	PropExposed        = "internet_exposed" // bool
	PropExposureReason = "exposure_reason"  // string
	PropOpenPorts      = "open_ports"       // list, "tcp/443", "tcp/8000-9000", "all"; open to the internet
	PropPublic         = "public"           // bool, usable by anyone without signing in
	PropPublicIP       = "public_ip"        // string
	PropPrivateIP      = "private_ip"       // string
	PropPublicEndpoint = "public_endpoint"  // bool, has an address on the internet, whoever may use it
	PropAllowedCIDRs   = "allowed_cidrs"    // list, address ranges that may connect
	PropNetworkPolicy  = "network_policy"   // bool, incoming traffic is limited inside the network
	PropFlowLogs       = "flow_logs"        // bool

	// Storage and protection.
	PropEncrypted          = "encrypted"           // bool, at rest
	PropCustomerKey        = "customer_key"        // bool, with a key the customer controls
	PropTLSRequired        = "tls_required"        // bool
	PropMinTLS             = "min_tls"             // number, 1.2
	PropLogging            = "logging"             // bool, access or audit logging
	PropVersioned          = "versioned"           // bool
	PropBackup             = "backup"              // bool
	PropBackupDays         = "backup_days"         // number
	PropDeletionProtection = "deletion_protection" // bool
	PropSharedOutside      = "shared_outside"      // bool, shared with an account that was not scanned
	PropRotation           = "rotation"            // bool
	PropRotatedAt          = "rotated_at"          // time
	PropExpiresAt          = "expires_at"          // time
	PropPublicAccessBlock  = "public_access_block" // bool, a setting that stops public access whatever a policy says
	PropAnonymousAccess    = "anonymous_access"    // bool, the service allows requests without a login
	PropLocalAuth          = "local_auth"          // bool, a shared key works besides an identity
	PropLogValidation      = "log_validation"      // bool
	PropAllRegions         = "all_regions"         // bool
	PropEngine             = "engine"              // string
	PropAutoUpdate         = "auto_update"         // bool
	PropDataScan           = "data_scan"           // one of the Scan values

	// Identities.
	PropIdentityKind      = "identity_kind"       // one of the Identity values
	PropAdmin             = "admin"               // bool, full control of the account or cluster
	PropEscalates         = "escalates"           // bool, can give itself more rights
	PropEscalation        = "escalation"          // list, how
	PropMFA               = "mfa"                 // bool
	PropConsoleAccess     = "console_access"      // bool, can sign in with a password
	PropExternal          = "external"            // bool, belongs to another account or company
	PropActive            = "active"              // bool
	PropKeyID             = "key_id"              // string, public id of an access key, never the secret
	PropFederatedSubjects = "federated_subjects"  // list of patterns "<issuer> <subject>" that may become this identity
	PropOIDCSubjects      = "oidc_subjects"       // list of "<issuer> <subject>" this account signs in as
	PropCloudIdentity     = "cloud_identity"      // string, cloud identity a service account names
	PropUnusedDays        = "unused_days"         // number
	PropAssumableByAnyone = "assumable_by_anyone" // bool, trust with no limit on who

	// Joining the same thing seen by two sources.
	PropSignInName = "sign_in_name" // string, what a workload names to become this identity: role ARN, client id, account email
	// bool, a container on this machine can get the machine's identity from the metadata service
	PropMetadataReachable = "metadata_reachable"
	PropInstanceID        = "instance_id" // string, "aws:i-0abc", "azure:<resource id>", "gcp:<project>/<zone>/<name>"
	PropEndpoint          = "endpoint"    // string, API host in lower case

	// Containers, workloads and images.
	PropContainerID    = "container_id"    // string, full id
	PropContainerIDs   = "container_ids"   // list, full ids of the containers of a workload that run now
	PropImage          = "image"           // string, the reference it was started from
	PropImageID        = "image_id"        // string, sha256:...
	PropImages         = "images"          // list, all references of a workload
	PropUser           = "user"            // string
	PropIsRoot         = "is_root"         // bool
	PropPrivileged     = "privileged"      // bool
	PropHostNetwork    = "host_network"    // bool
	PropHostPID        = "host_pid"        // bool
	PropPublishedPorts = "published_ports" // list, "0.0.0.0:8081->80/tcp" or "0.0.0.0:5000-5010->5000-5010/udp"
	PropSourceRepo     = "source_repo"     // string, "host/owner/name" from the image label

	// Vulnerability scans, CVE nodes and HAS_CVE edges.
	PropCVEScan      = "cve_scan"       // one of the Scan values
	PropCVEScanError = "cve_scan_error" // string
	PropSeverity     = "severity"       // string
	PropTitle        = "title"          // string
	PropPackage      = "package"        // string
	PropVersion      = "version"        // string
	PropFixedVersion = "fixed_version"  // string
	PropExploited    = "exploited"      // bool, known to be used by attackers
	PropOS           = "os"             // string
	// string, what Trivy can be given to read this machine's disk: "ebs:snap-…" or "ami:ami-…"
	PropScanTarget   = "scan_target"
	PropScanTargetAt = "scan_target_at" // time, when that copy of the disk was made

	// Host path nodes and MOUNTS edges.
	PropSensitive = "sensitive"  // bool
	PropReason    = "reason"     // string
	PropTarget    = "target"     // string, path inside the container
	PropReadWrite = "read_write" // bool

	// Secrets, code issues and data classes.
	PropEnvName  = "env_name" // string
	PropFile     = "file"     // string, path inside a repository or image
	PropLine     = "line"     // number
	PropCategory = "category" // string
	PropCount    = "count"    // number
	PropObjects  = "objects"  // number, objects of a sample that hold the data
	PropExample  = "example"  // string, name of one object, never its content

	// Edges.
	PropPorts       = "ports"       // list
	PropScope       = "scope"       // string, one of the Scope values
	PropConditional = "conditional" // bool, holds only if a policy condition is met
	PropCondition   = "condition"   // string
	PropAllOf       = "all_of"      // string, a node type: the edge to an account stands for every node of the type in it
	PropVia         = "via"         // string, the permission or setting behind the edge
)

// Values of cve_scan and data_scan.
const (
	CVEScanOK          = "ok"
	CVEScanFailed      = "failed"
	CVEScanUnavailable = "unavailable"
	CVEScanSkipped     = "skipped"
)

// Values of identity_kind.
const (
	IdentityUser           = "user"
	IdentityRole           = "role"
	IdentityGroup          = "group"
	IdentityServiceAccount = "service_account" // also managed identities and service principals
	IdentityRoot           = "root"
	IdentityEveryone       = "everyone" // anyone on the internet
	IdentityAnySignedIn    = "any_signed_in"
	IdentityService        = "service" // a service of the provider
)

// Values of scope on an EXPOSES edge.
const (
	ScopeInternet = "internet" // the firewalls that were read let any address in
	ScopeNetwork  = "network"  // published beyond the host; what is in between was not read
)
