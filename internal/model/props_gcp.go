package model

// Properties that only Google Cloud sets.
const (
	// Projects.
	PropGCPOSLogin         = "gcp_os_login"             // bool, SSH keys come from IAM (project or instance metadata)
	PropGCPProjectSSHKeys  = "gcp_project_ssh_keys"     // bool, the project has SSH keys for every instance
	PropGCPSinkAll         = "gcp_log_sink_all"         // bool, a sink exports every log entry
	PropGCPDataAccessLogs  = "gcp_data_access_logs"     // bool, data reads and writes are logged for all services
	PropGCPConsumerMembers = "gcp_consumer_accounts"    // number, members with a consumer mail address
	PropGCPActAsMembers    = "gcp_act_as_members"       // number, users and groups that can act as any service account
	PropGCPBasicMembers    = "gcp_basic_role_members"   // number, users, groups and service accounts with Owner or Editor
	PropGCPDefaultNetwork  = "gcp_default_network"      // bool, the network made for every new project
	PropGCPLegacyNetwork   = "gcp_legacy_network"       // bool, a network without subnetworks
	PropGCPPrivateAccess   = "gcp_private_access"       // bool, Google APIs without a public address
	PropGCPDirection       = "gcp_direction"            // string, ingress or egress
	PropGCPPriority        = "gcp_priority"             // number
	PropGCPFirewallLogs    = "gcp_firewall_logs"        // bool
	PropGCPSerialPort      = "gcp_serial_port"          // bool, the interactive serial console is on
	PropGCPBlockSSHKeys    = "gcp_block_project_keys"   // bool, project SSH keys do not reach the instance
	PropGCPIPForward       = "gcp_ip_forward"           // bool
	PropGCPSecureBoot      = "gcp_secure_boot"          // bool
	PropGCPVTPM            = "gcp_vtpm"                 // bool
	PropGCPIntegrity       = "gcp_integrity_monitoring" // bool
	PropGCPDefaultSA       = "gcp_default_service_account"
	PropGCPFullScope       = "gcp_full_api_access" // bool, the machine's token is limited by IAM only
	PropGCPScopes          = "gcp_access_scopes"   // list
	PropGCPServiceAccount  = "gcp_service_account" // string, email the resource runs as

	// Identities and keys. The type is the member prefix: user, group, domain,
	// serviceAccount, serviceAgent, principal, everyone, or limited for a
	// service account seen through the access scopes of a machine.
	PropGCPPrincipalType = "gcp_principal_type"    // string
	PropGCPUserKeys      = "gcp_user_managed_keys" // number
	PropGCPExternalTrust = "gcp_external_trust"    // list, federated principals that may become the account
	PropGCPPoolWideTrust = "gcp_pool_wide_trust"   // bool, everyone of an identity pool may become the account

	// Storage and data.
	PropGCPUniformAccess = "gcp_uniform_access"    // bool, object ACLs are off
	PropGCPPublicWrite   = "gcp_public_write"      // bool, anyone can change what is stored
	PropGCPPointInTime   = "gcp_point_in_time"     // bool
	PropGCPSoftDelete    = "gcp_soft_delete"       // bool
	PropGCPRotationDays  = "gcp_rotation_days"     // number
	PropGCPPushHTTPS     = "gcp_push_https"        // bool
	PropGCPPushAuth      = "gcp_push_signed"       // bool, pushes carry a signed token
	PropGCPVulnScanning  = "gcp_registry_scanning" // bool

	// GKE.
	PropGCPWorkloadIdentity = "gcp_workload_identity"
	PropGCPMetadataServer   = "gcp_gke_metadata_server" // bool, every node pool hides the node's credential
	PropGCPLegacyABAC       = "gcp_legacy_abac"
	PropGCPPrivateNodes     = "gcp_private_nodes"
	PropGCPShieldedNodes    = "gcp_shielded_nodes"
	PropGCPBinaryAuth       = "gcp_binary_authorization"
	PropGCPClientCert       = "gcp_client_certificate"
	PropGCPBasicAuth        = "gcp_basic_auth"
	PropGCPReleaseChannel   = "gcp_release_channel" // bool, the cluster follows one
	PropGCPAutoRepair       = "gcp_auto_repair"
	PropGCPDNSEndpoint      = "gcp_dns_endpoint_external" // bool

	// Serverless and AI.
	PropGCPIngress     = "gcp_ingress"               // string
	PropGCPIAP         = "gcp_iap"                   // bool
	PropGCPProxyAccess = "gcp_notebook_proxy_access" // bool
)

var _ = register(map[string]Kind{
	PropGCPOSLogin: KindBool, PropGCPProjectSSHKeys: KindBool, PropGCPSinkAll: KindBool,
	PropGCPDataAccessLogs: KindBool, PropGCPConsumerMembers: KindNumber, PropGCPActAsMembers: KindNumber,
	PropGCPBasicMembers: KindNumber, PropGCPDefaultNetwork: KindBool, PropGCPLegacyNetwork: KindBool,
	PropGCPPrivateAccess: KindBool, PropGCPDirection: KindString, PropGCPPriority: KindNumber,
	PropGCPFirewallLogs: KindBool, PropGCPSerialPort: KindBool, PropGCPBlockSSHKeys: KindBool,
	PropGCPIPForward: KindBool, PropGCPSecureBoot: KindBool, PropGCPVTPM: KindBool, PropGCPIntegrity: KindBool,
	PropGCPDefaultSA: KindBool, PropGCPFullScope: KindBool, PropGCPScopes: KindList, PropGCPServiceAccount: KindString,
	PropGCPPrincipalType: KindString, PropGCPUserKeys: KindNumber, PropGCPExternalTrust: KindList,
	PropGCPPoolWideTrust: KindBool, PropGCPUniformAccess: KindBool, PropGCPPublicWrite: KindBool,
	PropGCPPointInTime: KindBool, PropGCPSoftDelete: KindBool, PropGCPRotationDays: KindNumber,
	PropGCPPushHTTPS: KindBool, PropGCPPushAuth: KindBool, PropGCPVulnScanning: KindBool,
	PropGCPWorkloadIdentity: KindBool, PropGCPMetadataServer: KindBool, PropGCPLegacyABAC: KindBool,
	PropGCPPrivateNodes: KindBool, PropGCPShieldedNodes: KindBool, PropGCPBinaryAuth: KindBool,
	PropGCPClientCert: KindBool, PropGCPBasicAuth: KindBool, PropGCPReleaseChannel: KindBool,
	PropGCPAutoRepair: KindBool, PropGCPDNSEndpoint: KindBool, PropGCPIngress: KindString, PropGCPIAP: KindBool,
	PropGCPProxyAccess: KindBool,
})
