# Cloud and cluster activity

`kestrel watch aws|azure|gcp` reads the audit log from where it stopped last,
every five minutes or once with `--once`. `kestrel watch kubernetes --audit-log
FILE` follows an audit file. Each event is judged against the `activity_rules`.

It was tested against events built from the providers' documented forms, not
against a real account or cluster. It is detection after the fact: an alert comes
minutes after the call, and nothing is stopped.

## What an event can show

An event holds who called, what, on what, from where and whether it worked. It
does **not** hold the request or the response, which are never kept. So no rule
says what a call changed something to:

- A security rule was added, not that it admits every address.
- A bucket policy or a snapshot's sharing changed, not that it became public.
- Rights changed, not that they are administrator rights.
- A cluster role binding was written, not that it binds `cluster-admin`.
- A key was made, not that it is for someone other than the caller. The alert
  shows the actor and the target.
- A privileged pod can not be told from any other. `kestrel admission` and the
  posture rules see that; there is no activity rule for it.

A title therefore says "changed" or "written" where a call can turn a setting on
as well as off. "Deleted", "removed" and "turned off" are used only for calls
that can do nothing else.

The next scan judges the resource as it then is.

## What is read

| Source | What the rules see |
|---|---|
| AWS | CloudTrail management events that change something, and console sign-ins. Read-only calls are not asked for, so probing by listing and describing is not seen. |
| Azure | The subscription's activity log, Administrative and Policy entries, at their end. The directory's own logs (sign-ins, application secrets, taking access to all subscriptions) are not read. |
| Google Cloud | The project's Admin Activity audit log. Data access logs are not read, and policy changes above the project are not seen. |
| Kubernetes | The audit file, as far as the cluster's audit policy records. A policy that drops a request hides it. |

`docs/coverage/` of each cloud lists the permissions.

## Rules

The rule's file, `internal/rules/builtin/activity.yaml`, has every operation of
each rule.

| Rule | Severity | Alerts on | Operations | When |
|---|---|---|---|---|
| CLOUD-AWS-001 | HIGH | CloudTrail trail or event data store stopped or deleted | `StopLogging`, `DeleteTrail`, `StopEventDataStoreIngestion` and 1 more | succeeded true |
| CLOUD-AWS-002 | MEDIUM | CloudTrail trail, event data store or event selection changed | `UpdateTrail`, `PutEventSelectors`, `PutInsightSelectors` and 1 more | succeeded true |
| CLOUD-AWS-003 | HIGH | Root user used | `*` | root true |
| CLOUD-AWS-004 | HIGH | Console sign-in for which AWS recorded no MFA | `ConsoleLogin` | succeeded true, mfa false |
| CLOUD-AWS-005 | MEDIUM | Repeated failed console sign-ins | `ConsoleLogin` | succeeded false; 5 in 10 min |
| CLOUD-AWS-006 | MEDIUM | Many failed calls by one actor in a short time | `*` | succeeded false; 20 in 5 min |
| CLOUD-AWS-007 | MEDIUM | Long-lived credential of a user created or changed | `CreateAccessKey`, `UpdateAccessKey`, `CreateServiceSpecificCredential` and 2 more | succeeded true |
| CLOUD-AWS-008 | MEDIUM | IAM rights, permissions boundary or role trust changed | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy` and 19 more | succeeded true |
| CLOUD-AWS-009 | HIGH | Block Public Access removed from a bucket or the account | `DeleteBucketPublicAccessBlock`, `DeleteAccountPublicAccessBlock` | succeeded true |
| CLOUD-AWS-010 | LOW | Bucket policy, access list or ownership setting changed | `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPolicy` and 2 more | succeeded true |
| CLOUD-AWS-011 | MEDIUM | Security group rule added or changed | `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`, `AuthorizeSecurityGroupEgress` | succeeded true |
| CLOUD-AWS-012 | MEDIUM | Sharing of a snapshot or machine image changed | `ModifySnapshotAttribute`, `ModifyImageAttribute`, `ModifyDBSnapshotAttribute` and 1 more | succeeded true |
| CLOUD-AWS-013 | HIGH | Threat detection, configuration recording or scanning turned off | `DeleteDetector`, `StopConfigurationRecorder`, `DeleteConfigurationRecorder` and 5 more | succeeded true |
| CLOUD-AWS-014 | HIGH | KMS key disabled, scheduled for deletion or its key material deleted | `ScheduleKeyDeletion`, `DisableKey`, `DeleteImportedKeyMaterial` | succeeded true |
| CLOUD-AWS-015 | MEDIUM | Console password of a user set or changed | `CreateLoginProfile`, `UpdateLoginProfile` | succeeded true |
| CLOUD-AWS-016 | MEDIUM | MFA device of a user deactivated or deleted | `DeactivateMFADevice`, `DeleteVirtualMFADevice` | succeeded true |
| CLOUD-AWS-017 | MEDIUM | Block Public Access settings changed | `PutBucketPublicAccessBlock`, `PutAccountPublicAccessBlock` | succeeded true |
| CLOUD-AWS-018 | MEDIUM | Threat detection, recording or key rotation settings changed | `UpdateDetector`, `UpdateMemberDetectors`, `CreateFilter` and 15 more | succeeded true |
| CLOUD-AWS-019 | LOW | Policy that lets others use a key, secret, image or function changed | `PutKeyPolicy`, `PutResourcePolicy`, `SetRepositoryPolicy` and 3 more | succeeded true |
| CLOUD-AWS-020 | MEDIUM | Flow logs, a log group or a log stream deleted | `DeleteFlowLogs`, `DeleteLogGroup`, `DeleteLogStream` | succeeded true |
| CLOUD-AWS-021 | MEDIUM | Sign-in through an identity provider set up or changed | `CreateSAMLProvider`, `UpdateSAMLProvider`, `CreateOpenIDConnectProvider` and 2 more | succeeded true |
| CLOUD-AWS-022 | MEDIUM | Network ACL entry added, changed or removed | `CreateNetworkAclEntry`, `ReplaceNetworkAclEntry`, `DeleteNetworkAclEntry` | succeeded true |
| CLOUD-AWS-023 | LOW | Copying, expiry, versioning, logging or encryption of a bucket changed | `PutBucketReplication`, `PutBucketLifecycle`, `PutBucketVersioning` and 3 more | succeeded true |
| CLOUD-GCP-001 | HIGH | Log sink, log bucket or log deleted | `google.logging.v2.ConfigServiceV2.DeleteSink`, `google.logging.v2.ConfigServiceV2.DeleteBucket`, `google.logging.v2.LoggingServiceV2.DeleteLog` | succeeded true |
| CLOUD-GCP-002 | MEDIUM | Log sink, log exclusion or log bucket changed | `google.logging.v2.ConfigServiceV2.UpdateSink`, `google.logging.v2.ConfigServiceV2.CreateExclusion`, `google.logging.v2.ConfigServiceV2.UpdateExclusion` and 1 more | succeeded true |
| CLOUD-GCP-003 | MEDIUM | Service account key created, uploaded or enabled | `google.iam.admin.v1.CreateServiceAccountKey`, `google.iam.admin.v1.UploadServiceAccountKey`, `google.iam.admin.v1.EnableServiceAccountKey` | succeeded true |
| CLOUD-GCP-004 | MEDIUM | Access policy of a project, folder or organization changed | `*SetIamPolicy` | succeeded true |
| CLOUD-GCP-005 | MEDIUM | Access to a service account or a custom role changed | `google.iam.admin.v1.SetIAMPolicy`, `google.iam.admin.v1.CreateRole`, `google.iam.admin.v1.UpdateRole` and 2 more | succeeded true |
| CLOUD-GCP-006 | MEDIUM | Firewall rule or firewall policy rule added, changed or deleted | `*.compute.firewalls.insert`, `*.compute.firewalls.patch`, `*.compute.firewalls.update` and 4 more | succeeded true |
| CLOUD-GCP-007 | LOW | Bucket permissions or settings changed | `storage.setIamPermissions`, `storage.buckets.update` | succeeded true |
| CLOUD-GCP-008 | MEDIUM | Access to a disk, snapshot or image changed | `*.compute.disks.setIamPolicy`, `*.compute.snapshots.setIamPolicy`, `*.compute.images.setIamPolicy` and 1 more | succeeded true |
| CLOUD-GCP-009 | HIGH | KMS key version scheduled for destruction | `*DestroyCryptoKeyVersion` | succeeded true |
| CLOUD-GCP-010 | MEDIUM | Many failed calls by one actor in a short time | `*` | succeeded false; 20 in 5 min |
| CLOUD-GCP-011 | MEDIUM | KMS key version changed | `*UpdateCryptoKeyVersion`, `*UpdateCryptoKeyPrimaryVersion` | succeeded true |
| CLOUD-GCP-012 | MEDIUM | Workload identity provider created or changed | `google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider`, `google.iam.v1.WorkloadIdentityPools.UpdateWorkloadIdentityPoolProvider` | succeeded true |
| CLOUD-GCP-013 | LOW | Access policy of a service, secret, key or dataset changed | `*SetIamPolicy`, `*SetIamPolicy`, `*SetIamPolicy` and 4 more | succeeded true |
| CLOUD-GCP-014 | MEDIUM | A service of the project turned off | `google.api.serviceusage.v1.ServiceUsage.DisableService` | succeeded true |
| CLOUD-AZ-001 | HIGH | Log export, log workspace, flow log or activity log alert deleted | `diagnosticsettings/delete`, `activitylogalerts/delete`, `logprofiles/delete` and 2 more | succeeded true |
| CLOUD-AZ-002 | MEDIUM | Role assignment or custom role changed | `roleassignments/write`, `roledefinitions/write`, `roleassignments/delete` and 3 more | succeeded true |
| CLOUD-AZ-003 | MEDIUM | Firewall or network security rule written or deleted | `networksecuritygroups/write`, `networksecuritygroups/securityrules/write`, `networksecuritygroups/delete` and 4 more | succeeded true |
| CLOUD-AZ-004 | MEDIUM | Download link asked for a disk or snapshot, or an image gallery shared | `disks/begingetaccess/action`, `snapshots/begingetaccess/action`, `galleries/share/action` | succeeded true |
| CLOUD-AZ-005 | LOW | Storage account keys or access signatures listed or renewed | `storageaccounts/listkeys/action`, `storageaccounts/regeneratekey/action`, `storageaccounts/listaccountsas/action` and 1 more | succeeded true |
| CLOUD-AZ-006 | MEDIUM | Defender plan, security contact, alert suppression or security solution changed | `pricings/write`, `securitysolutions/delete`, `pricings/delete` and 2 more | succeeded true |
| CLOUD-AZ-007 | HIGH | Key vault deleted or purged | `vaults/delete`, `locations/deletedvaults/purge/action` | succeeded true |
| CLOUD-AZ-008 | MEDIUM | Federated credential written on a managed identity | `userassignedidentities/federatedidentitycredentials/write` | succeeded true |
| CLOUD-AZ-009 | MEDIUM | Many failed operations by one actor in a short time | `*` | succeeded false; 20 in 5 min |
| CLOUD-AZ-010 | MEDIUM | Diagnostic setting written | `diagnosticsettings/write` | succeeded true |
| CLOUD-AZ-011 | MEDIUM | Key vault or its access policy written | `vaults/write`, `vaults/accesspolicies/write` | succeeded true |
| CLOUD-AZ-012 | LOW | Storage account or blob container settings written | `storageaccounts/write`, `storageaccounts/blobservices/containers/write` | succeeded true |
| CLOUD-K8S-001 | HIGH | Request without sign-in was served | `* pods*`, `* secrets*`, `* configmaps*` and 23 more | anonymous true, succeeded true |
| CLOUD-K8S-002 | MEDIUM | Exec or attach into a pod was requested | `create pods/exec`, `get pods/exec`, `create pods/attach` and 1 more |  |
| CLOUD-K8S-003 | LOW | Port forward or proxy to a pod or service was requested | `create pods/portforward`, `get pods/portforward`, `create pods/proxy` and 3 more |  |
| CLOUD-K8S-004 | MEDIUM | Secrets listed or watched | `list secrets`, `watch secrets` | succeeded true |
| CLOUD-K8S-005 | HIGH | Cluster role binding created or changed | `create clusterrolebindings`, `update clusterrolebindings`, `patch clusterrolebindings` | succeeded true |
| CLOUD-K8S-006 | MEDIUM | Debug container added to a running pod | `patch pods/ephemeralcontainers`, `update pods/ephemeralcontainers` | succeeded true |
| CLOUD-K8S-007 | MEDIUM | Admission webhook or policy created, changed or deleted | `update validatingwebhookconfigurations`, `patch validatingwebhookconfigurations`, `delete validatingwebhookconfigurations` and 27 more | succeeded true |
| CLOUD-K8S-008 | MEDIUM | Many failed requests by one actor in a short time | `*` | succeeded false; 30 in 5 min |
| CLOUD-K8S-009 | MEDIUM | Role, cluster role or role binding written | `create roles`, `update roles`, `patch roles` and 6 more | succeeded true |
| CLOUD-K8S-010 | MEDIUM | Kubelet reached through the node proxy | `create nodes/proxy`, `get nodes/proxy` | succeeded true |
| CLOUD-K8S-011 | MEDIUM | Certificate signing request approved or denied | `update certificatesigningrequests/approval`, `patch certificatesigningrequests/approval` | succeeded true |

The operation is written with its service: `cloudtrail.amazonaws.com:StopLogging`,
`microsoft.authorization:roleassignments/write` (Azure, in lower case),
`iam.googleapis.com:google.iam.admin.v1.CreateServiceAccountKey`,
`kubernetes:create pods/exec`. A condition on something the log did not say does
not match.

Your own rules file replaces these; with `extends: builtin` it adds to them and
can turn rules off with `disable`. Exceptions apply to findings, not to alerts.

Rules that are noisy in some environments: secrets listed or watched
(controllers do it), admission webhooks and roles written (controllers rewrite
their own), the node proxy (some monitoring reads through it), security group
rules and IAM rights changed (infrastructure tools), many failed calls (broken
jobs), storage account keys listed (many tools do).

A watch on secrets is logged when it ends, so its alert comes then.

Not watched, although they can matter: a new KMS grant (cloud services make them
all the time), a token asked for a service account (every node does it), and a
pod or a deployment made or changed (the next scan and `kestrel admission` judge
those).

## Blast radius

When the actor is an identity of the last scan, the alert carries what it can do:

| Tag | Meaning |
|---|---|
| `ADMIN` | the identity has full control |
| `CAN_ADMIN_ACCOUNT` | it, or an identity it can become (through five others at most), can administer an account or cluster |
| `CAN_REACH_DATA` | it, or an identity it can become, can read or change a store known to hold sensitive data. Without `--sample-data` in the scan no store is known to |
| `EXTERNAL` | it belongs to another account or company |
| `ROOT` | the root user, or in Kubernetes a member of `system:masters` |
| `NO_MFA` | the log says no second factor was used, or the identity has none |
| `NOT_IN_LAST_SCAN` | the scans do not know this actor |

Edges that hold only under a policy condition count, so the tags say what the
identity may be able to do.

## Late events

A cloud's log makes an event readable some time after it happened: Microsoft
says 3 to 20 minutes for the activity log, AWS about 5 minutes on average for
CloudTrail and no guarantee. Each read therefore asks again for the last 30
minutes before the cursor.

**An event that the log makes readable within 30 minutes of its time is judged.
One that takes longer may be missed, and Kestrel can not tell that it was.**

This holds as long as a read is not cut short. When it is, the read says so and
is incomplete:

- AWS: a read takes at most 2,000 events that change something, and 2,000
  console sign-ins, for each region, newest first. In a region with more than
  that in 30 minutes, late events older than the newest 2,000 are not seen.
- Google Cloud: a read takes at most 100,000 entries, newest first. Older ones
  are left out.

## Repeats, limits and what is kept

- An event is handled once: events are told apart by their id. The ids of events
  that matched a rule are kept with the cursor, so `--once` from a timer does not
  repeat alerts.
- 100,000 ids are kept. When more events than that match, the oldest tenth is
  forgotten and the log says from when. An event that old which is met again is
  not judged: it can not be told from one that was handled. Such events are
  counted, and the run is incomplete.
- A rule with a count alerts when one actor in one account reaches it within the
  window. It then stays silent about that actor for events from one window
  before those until one window after them. Counts survive restarts. 5,000
  rule-and-actor pairs are counted at once, and a count of more than 1,000 is
  treated as 1,000.
- One rule raises at most 20 alerts a minute for one actor. The rest are counted
  and logged.
- The cursor never moves past a read that failed. When only a part could not be
  read (a region, the rest of a long answer), the cursor waits and the same time
  is read again, for at most six hours; then it moves on and says what is
  skipped. While it waits, newer events of a log that answers oldest first may be
  delayed.
- A followed audit file is read from its start. Events are told apart by id, not
  by time, so a second file (another API server) or a rotated one is judged
  whatever time it covers, and the same file read again raises nothing twice.

## Delivery

An alert that a destination (the database, the terminal, a webhook, a hub) does
not take is kept with the cursor and sent again: at the next read, or while a
file is followed every five minutes, and at the next start. After three failures
in a row a destination is left alone for five minutes. A run with `--once` that
leaves alerts waiting fails.

At most 500 alerts wait. Past that the oldest are dropped, and the log says how
many.

An alert can arrive twice:

- when a destination took it and the answer was lost, such as a webhook that
  accepted the request after Kestrel stopped waiting: Kestrel can not tell that
  from a failure;
- when Kestrel is killed, or the state can not be saved, between sending and
  saving.

A destination is recognised by its kind, so a changed webhook address gets what
waited for the old one. What waits for a destination that is no longer named is
given up once the others have it.
