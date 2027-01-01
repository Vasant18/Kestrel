package activity

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// matching lists the built-in rules that a call raises when it succeeds.
func matching(set *rules.Set, provider, action string) []string {
	ev := model.ActivityEvent{Provider: provider, Action: action, Succeeded: yes()}
	var out []string
	for _, r := range set.Activity {
		// The rule on the root user and the counts take any action.
		if r.Count == 0 && !slices.Equal(r.Actions, []string{"*"}) && r.Matches(&ev) {
			out = append(out, r.ID)
		}
	}
	return out
}

// A call that does what a watched one does is watched too.
func TestSiblingCallsAreWatched(t *testing.T) {
	set := builtin(t)
	for provider, actions := range map[string][]string{
		"aws": {
			"cloudtrail:StopEventDataStoreIngestion", "cloudtrail:DeleteEventDataStore", "cloudtrail:PutInsightSelectors", "cloudtrail:UpdateEventDataStore",
			"iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:UpdateAccessKey", "iam:CreateServiceSpecificCredential",
			"iam:ResetServiceSpecificCredential", "iam:UploadSSHPublicKey",
			"iam:DeactivateMFADevice", "iam:DeleteVirtualMFADevice",
			"iam:DetachUserPolicy", "iam:DetachRolePolicy", "iam:DetachGroupPolicy",
			"iam:DeleteUserPolicy", "iam:DeleteRolePolicy", "iam:DeleteGroupPolicy",
			"iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary",
			"iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
			"iam:CreateRole", "iam:AddRoleToInstanceProfile",
			"iam:CreateSAMLProvider", "iam:UpdateSAMLProvider", "iam:CreateOpenIDConnectProvider",
			"iam:UpdateOpenIDConnectProviderThumbprint", "iam:AddClientIDToOpenIDConnectProvider",
			"s3:PutBucketPublicAccessBlock", "s3:PutAccountPublicAccessBlock",
			"s3:DeleteBucketPolicy", "s3:PutBucketOwnershipControls", "s3:DeleteBucketOwnershipControls",
			"s3:PutBucketReplication", "s3:PutBucketLifecycle", "s3:PutBucketVersioning", "s3:PutBucketLogging", "s3:DeleteBucketEncryption",
			"ec2:AuthorizeSecurityGroupEgress", "ec2:CreateNetworkAclEntry", "ec2:ReplaceNetworkAclEntry", "ec2:DeleteNetworkAclEntry",
			"ec2:DeleteFlowLogs", "logs:DeleteLogGroup", "logs:DeleteLogStream",
			"guardduty:UpdateDetector", "guardduty:UpdateMemberDetectors", "guardduty:CreateFilter", "guardduty:UpdateFilter",
			"guardduty:CreateIPSet", "guardduty:UpdateIPSet", "guardduty:DeletePublishingDestination",
			"guardduty:StopMonitoringMembers", "guardduty:DisassociateMembers", "guardduty:DeleteMembers",
			"guardduty:DisassociateFromAdministratorAccount", "guardduty:DisassociateFromMasterAccount",
			"config:PutConfigurationRecorder", "config:PutDeliveryChannel",
			"securityhub:BatchDisableStandards", "securityhub:UpdateStandardsControl",
			"macie2:DisableMacie", "inspector2:Disable",
			"kms:DeleteImportedKeyMaterial", "kms:DisableKeyRotation", "kms:PutKeyPolicy",
			"secretsmanager:PutResourcePolicy", "ecr:SetRepositoryPolicy", "lambda:AddPermission20150331v2",
			"lambda:AddLayerVersionPermission", "ram:CreateResourceShare",
		},
		"gcp": {
			"logging:google.logging.v2.ConfigServiceV2.UpdateBucket",
			"iam:google.iam.admin.v1.EnableServiceAccountKey", "iam:google.iam.admin.v1.DeleteRole", "iam:google.iam.admin.v1.UndeleteRole",
			"iam:google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider",
			"iam:google.iam.v1.WorkloadIdentityPools.UpdateWorkloadIdentityPoolProvider",
			"compute:v1.compute.firewalls.delete", "compute:v1.compute.networkFirewallPolicies.addRule",
			"compute:v1.compute.firewallPolicies.patchRule", "compute:v1.compute.regionNetworkFirewallPolicies.removeRule",
			"compute:v1.compute.machineImages.setIamPolicy",
			"storage:storage.buckets.update",
			"cloudkms:UpdateCryptoKeyVersion", "cloudkms:UpdateCryptoKeyPrimaryVersion", "cloudkms:SetIamPolicy",
			"run:google.cloud.run.v2.Services.SetIamPolicy", "cloudfunctions:google.cloud.functions.v1.CloudFunctionsService.SetIamPolicy",
			"secretmanager:google.iam.v1.IAMPolicy.SetIamPolicy", "bigquery:google.iam.v1.IAMPolicy.SetIamPolicy",
			"pubsub:google.iam.v1.IAMPolicy.SetIamPolicy", "artifactregistry:google.devtools.artifactregistry.v1.ArtifactRegistry.SetIamPolicy",
			"serviceusage:google.api.serviceusage.v1.ServiceUsage.DisableService",
		},
		"azure": {
			"microsoft.insights:diagnosticsettings/write", "microsoft.insights:activitylogalerts/delete", "microsoft.insights:logprofiles/delete",
			"microsoft.operationalinsights:workspaces/delete", "microsoft.network:networkwatchers/flowlogs/delete",
			"microsoft.authorization:roleassignments/delete", "microsoft.authorization:roledefinitions/delete",
			"microsoft.authorization:roleassignmentschedulerequests/write", "microsoft.authorization:roleeligibilityschedulerequests/write",
			"microsoft.network:networksecuritygroups/delete", "microsoft.network:networksecuritygroups/securityrules/delete",
			"microsoft.network:azurefirewalls/write", "microsoft.network:firewallpolicies/rulecollectiongroups/write",
			"microsoft.sql:servers/firewallrules/write",
			"microsoft.compute:galleries/share/action",
			"microsoft.storage:storageaccounts/regeneratekey/action", "microsoft.storage:storageaccounts/listaccountsas/action",
			"microsoft.storage:storageaccounts/listservicesas/action", "microsoft.storage:storageaccounts/write",
			"microsoft.storage:storageaccounts/blobservices/containers/write",
			"microsoft.security:pricings/delete", "microsoft.security:securitycontacts/delete", "microsoft.security:alertssuppressionrules/write",
			"microsoft.keyvault:locations/deletedvaults/purge/action", "microsoft.keyvault:vaults/write",
			"microsoft.keyvault:vaults/accesspolicies/write",
		},
		"kubernetes": {
			"watch secrets",
			"create mutatingwebhookconfigurations", "create validatingwebhookconfigurations", "deletecollection validatingwebhookconfigurations",
			"update validatingadmissionpolicies", "delete validatingadmissionpolicybindings", "patch mutatingadmissionpolicies",
			"create rolebindings", "patch roles", "update clusterroles",
			"create pods/proxy", "get services/proxy", "create nodes/proxy", "get nodes/proxy",
			"update certificatesigningrequests/approval", "patch certificatesigningrequests/approval",
		},
	} {
		for _, action := range actions {
			switch provider {
			case "aws":
				service, name, _ := strings.Cut(action, ":")
				action = service + ".amazonaws.com:" + name
			case "gcp":
				service, name, _ := strings.Cut(action, ":")
				action = service + ".googleapis.com:" + name
			case "kubernetes":
				action = "kubernetes:" + action
			}
			if got := matching(set, provider, action); len(got) == 0 {
				t.Errorf("%s: no rule", action)
			}
		}
	}
}

// Every way of writing to what guards new objects is watched, and no reading.
func TestAdmissionWrites(t *testing.T) {
	set := builtin(t)
	for _, kind := range []string{"validating", "mutating"} {
		for _, what := range []string{"webhookconfigurations", "admissionpolicies", "admissionpolicybindings"} {
			for verb, want := range map[string]bool{"create": true, "update": true, "patch": true, "delete": true,
				"deletecollection": true, "get": false, "list": false, "watch": false} {
				action := "kubernetes:" + verb + " " + kind + what
				if got := matching(set, "kubernetes", action); (len(got) > 0) != want {
					t.Errorf("%s: %v", action, got)
				}
			}
		}
	}
}

// The request is not read, so a call that writes a setting may have turned it on
// as well as off.
func TestAWrittenSettingIsNotCalledTurnedOff(t *testing.T) {
	set := builtin(t)
	for _, action := range []string{"guardduty.amazonaws.com:UpdateDetector", "s3.amazonaws.com:PutBucketPublicAccessBlock",
		"s3.amazonaws.com:PutAccountPublicAccessBlock", "config.amazonaws.com:PutConfigurationRecorder"} {
		for _, id := range matching(set, "aws", action) {
			for _, r := range set.Activity {
				title := strings.ToLower(r.Title)
				if r.ID == id && (strings.Contains(title, "turned off") || strings.Contains(title, "removed") || strings.Contains(title, "disabled")) {
					t.Errorf("%s: %q", action, r.Title)
				}
			}
		}
	}
}

// Reading calls and health checks raise nothing.
func TestOrdinaryCallsRaiseNothing(t *testing.T) {
	set := builtin(t)
	for provider, actions := range map[string][]string{
		"aws": {"iam.amazonaws.com:ListUsers", "s3.amazonaws.com:GetBucketPublicAccessBlock", "guardduty.amazonaws.com:GetDetector",
			"ec2.amazonaws.com:DescribeSecurityGroups", "kms.amazonaws.com:Decrypt"},
		"gcp": {"compute.googleapis.com:v1.compute.firewalls.list", "storage.googleapis.com:storage.buckets.get",
			"compute.googleapis.com:v1.compute.instances.insert"},
		"azure": {"microsoft.storage:storageaccounts/read", "microsoft.compute:virtualmachines/start/action"},
		"kubernetes": {"kubernetes:get secrets", "kubernetes:list rolebindings", "kubernetes:watch validatingwebhookconfigurations",
			"kubernetes:create pods", "kubernetes:get nodes", "kubernetes:create serviceaccounts/token",
			"kubernetes:update certificatesigningrequests/status", "kubernetes:get /healthz"},
	} {
		for _, action := range actions {
			if got := matching(set, provider, action); len(got) != 0 {
				t.Errorf("%s: %v", action, got)
			}
		}
	}
}
