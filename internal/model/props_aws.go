package model

// Properties that only the AWS collector sets.
const (
	// The account.
	PropAWSPasswordPolicy    = "aws_password_policy"        // bool, a password policy of the account's own is set
	PropAWSPasswordLength    = "aws_password_min_length"    // number
	PropAWSPasswordReuse     = "aws_password_reuse"         // number, earlier passwords that can not be used again
	PropAWSPasswordMaxAge    = "aws_password_max_age"       // number of days, 0 keeps a password for ever
	PropAWSEBSDefault        = "aws_ebs_default_encryption" // bool, new volumes are encrypted in every scanned region
	PropAWSEBSDefaultOff     = "aws_ebs_default_off"        // list of regions
	PropAWSAuditTrail        = "aws_audit_trail"            // bool, a trail records all management events of all regions
	PropAWSAuditEncrypted    = "aws_audit_log_kms"          // bool, that trail's files are encrypted with a KMS key
	PropAWSConfigRecording   = "aws_config_recording"       // bool, in every scanned region
	PropAWSConfigOff         = "aws_config_off"             // list of regions
	PropAWSThreatDetection   = "aws_guardduty"              // bool, on in every scanned region
	PropAWSThreatOff         = "aws_guardduty_off"          // list of regions
	PropAWSOIDCProviders     = "aws_oidc_providers"         // list of issuers the account trusts
	PropAWSModelLogging      = "aws_model_logging"          // bool, calls to models are logged in the region
	PropAWSAuditLogBucket    = "aws_audit_log_bucket"       // bool, the bucket a trail writes to
	PropAWSAccessKeys        = "aws_access_keys"            // number of active access keys of an identity
	PropAWSDirectPolicies    = "aws_direct_policies"        // bool, a user has policies of its own, not through a group
	PropAWSPasswordUnused    = "aws_password_unused_days"   // number, since the console password was last used
	PropAWSAnyServiceAccount = "aws_any_service_account"    // bool, a role trusts a cluster without naming a service account
	PropAWSIMDSv2            = "aws_imdsv2_required"        // bool
	PropAWSAutoPublicIP      = "aws_auto_public_ip"         // bool, a subnet gives new machines a public address
	PropAWSDefault           = "aws_default"                // bool, the VPC or security group that AWS made
	PropAWSHasRules          = "aws_has_rules"              // bool, a security group allows something
	PropAWSIngressPorts      = "aws_ingress_ports"          // list, ports a firewall lets every address reach
	PropAWSIngressV4         = "aws_ingress_ipv4"           // list, ports a firewall lets every IPv4 address reach
	PropAWSIngressV6         = "aws_ingress_ipv6"           // list, the same for IPv6
	PropAWSFullAccess        = "aws_full_access_policy"     // bool, an attached policy allows every action on every resource
	PropAWSClusterMember     = "aws_db_cluster_member"      // bool, a database instance belongs to a cluster
	PropAWSImageFunction     = "aws_image_function"         // bool, a function is packaged as a container image
	PropAWSWebListener       = "aws_web_listener"           // bool, a load balancer has an HTTP or HTTPS listener
	PropAWSTLSListener       = "aws_tls_listener"           // bool, a load balancer has an HTTPS or TLS listener
	PropAWSRotatable         = "aws_rotatable"              // bool, AWS can rotate the key
	PropAWSAttached          = "aws_attached"               // bool, a volume is attached to a machine
	PropAWSInternetFacing    = "aws_internet_facing"        // bool, a load balancer's scheme
	PropAWSMultiZone         = "aws_multi_az"               // bool
	PropAWSIAMAuth           = "aws_iam_database_auth"      // bool
	PropAWSRuntime           = "aws_runtime"                // string, of a function
	PropAWSURLAuth           = "aws_url_auth"               // string, "none" or "aws_iam"
	PropAWSOIDCIssuer        = "aws_oidc_issuer"            // string, of a cluster, without https://
	PropAWSNodeRoles         = "aws_node_roles"             // list of role ARNs of the node groups
	PropAWSSecretsEncrypted  = "aws_secrets_envelope"       // bool, a cluster encrypts its secrets with a KMS key
	PropAWSScanOnPush        = "aws_scan_on_push"           // bool
	PropAWSImmutableTags     = "aws_immutable_tags"         // bool
	PropAWSRootAccess        = "aws_root_access"            // bool, of a notebook
	PropAWSDirectInternet    = "aws_direct_internet"        // bool, a notebook reaches the internet by itself
	PropAWSGuardrail         = "aws_guardrail"              // bool, an agent has a guardrail
)

var _ = register(map[string]Kind{
	PropAWSPasswordPolicy: KindBool, PropAWSPasswordLength: KindNumber, PropAWSPasswordReuse: KindNumber,
	PropAWSPasswordMaxAge: KindNumber, PropAWSEBSDefault: KindBool, PropAWSEBSDefaultOff: KindList,
	PropAWSAuditTrail: KindBool, PropAWSAuditEncrypted: KindBool, PropAWSConfigRecording: KindBool,
	PropAWSConfigOff: KindList, PropAWSThreatDetection: KindBool, PropAWSThreatOff: KindList,
	PropAWSOIDCProviders: KindList, PropAWSModelLogging: KindBool, PropAWSAuditLogBucket: KindBool,
	PropAWSAccessKeys: KindNumber, PropAWSDirectPolicies: KindBool, PropAWSPasswordUnused: KindNumber,
	PropAWSAnyServiceAccount: KindBool, PropAWSIMDSv2: KindBool,
	PropAWSAutoPublicIP: KindBool, PropAWSDefault: KindBool, PropAWSHasRules: KindBool,
	PropAWSIngressPorts: KindList, PropAWSAttached: KindBool, PropAWSInternetFacing: KindBool,
	PropAWSMultiZone: KindBool, PropAWSIAMAuth: KindBool, PropAWSRuntime: KindString,
	PropAWSURLAuth: KindString, PropAWSOIDCIssuer: KindString, PropAWSNodeRoles: KindList,
	PropAWSSecretsEncrypted: KindBool, PropAWSScanOnPush: KindBool, PropAWSImmutableTags: KindBool,
	PropAWSIngressV4: KindList, PropAWSIngressV6: KindList, PropAWSFullAccess: KindBool,
	PropAWSClusterMember: KindBool, PropAWSImageFunction: KindBool, PropAWSWebListener: KindBool,
	PropAWSTLSListener: KindBool, PropAWSRotatable: KindBool,
	PropAWSRootAccess: KindBool, PropAWSDirectInternet: KindBool, PropAWSGuardrail: KindBool,
})
