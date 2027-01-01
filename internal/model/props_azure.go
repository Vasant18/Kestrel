package model

// Properties that only the Azure collector sets.
const (
	// bool, the service's own firewall lets every address connect. A caller may
	// still have to sign in, so this is not the same as internet_exposed.
	PropAzureAnyNetwork = "azure_any_network"

	PropAzureSoftDelete        = "azure_soft_delete"          // bool, deleted items can be brought back
	PropAzureRBACAuth          = "azure_rbac_authorization"   // bool, a vault is governed by role assignments, not access policies
	PropAzureServicesAllowed   = "azure_services_allowed"     // bool, any Azure customer's resources may connect
	PropAzureEntraAdmin        = "azure_entra_admin"          // bool, a database server has an Entra administrator
	PropAzureEntraOnly         = "azure_entra_only"           // bool, database passwords are not accepted
	PropAzureAuditDays         = "azure_audit_retention_days" // number, 0 keeps the records for ever
	PropAzurePasswordLogin     = "azure_password_login"       // bool, SSH accepts a password
	PropAzureSecureBoot        = "azure_secure_boot"          // bool
	PropAzurePlainFTP          = "azure_plain_ftp"            // bool, files can be uploaded over FTP without TLS
	PropAzureRemoteDebug       = "azure_remote_debugging"     // bool
	PropAzureKubernetesRBAC    = "azure_kubernetes_rbac"      // bool
	PropAzureFlowLogDays       = "azure_flow_log_days"        // number, 0 keeps the records for ever
	PropAzureDefenderOff       = "azure_defender_off"         // list, Defender plans on the free tier
	PropAzureUnalerted         = "azure_unalerted_changes"    // list, sensitive operations with no activity log alert
	PropAzureLogMissing        = "azure_log_categories_off"   // list, activity log categories that are not exported
	PropAzureOwners            = "azure_owners"               // number, principals that are Owner of the subscription
	PropAzureWorkloadOwners    = "azure_workload_owners"      // number, service principals among them
	PropAzureCustomOwnerRoles  = "azure_custom_owner_roles"   // number, custom roles that allow every action
	PropAzureManagedIdentities = "azure_managed_identity"     // string, "system" or "user"
)

var _ = register(map[string]Kind{
	PropAzureAnyNetwork: KindBool, PropAzureSoftDelete: KindBool, PropAzureRBACAuth: KindBool,
	PropAzureServicesAllowed: KindBool, PropAzureEntraAdmin: KindBool, PropAzureEntraOnly: KindBool,
	PropAzureAuditDays: KindNumber, PropAzurePasswordLogin: KindBool, PropAzureSecureBoot: KindBool,
	PropAzurePlainFTP: KindBool, PropAzureRemoteDebug: KindBool, PropAzureKubernetesRBAC: KindBool,
	PropAzureFlowLogDays: KindNumber, PropAzureDefenderOff: KindList, PropAzureUnalerted: KindList,
	PropAzureLogMissing: KindList, PropAzureOwners: KindNumber, PropAzureWorkloadOwners: KindNumber,
	PropAzureCustomOwnerRoles: KindNumber, PropAzureManagedIdentities: KindString,
})
