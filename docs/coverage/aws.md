# AWS coverage

`kestrel scan aws` reads one account. It only reads. The list of requests it can
send is in `internal/aws/ops.go`; a request that is not on it, or whose method,
host, action or path differ, is not signed or sent.

It has been tested against documented answers served by a local test server, and
against the moto emulator. It has not been run against a real AWS account.

## Sign-in

The first of these that is set up is used, and the output says which. One that is
set up and does not work ends the sign-in; no other identity is tried.

| Order | Credential | Settings |
|---|---|---|
| 1 | A profile, through the AWS CLI | `--profile` |
| 2 | Keys in the environment | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` |
| 3 | Web identity token | `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN` |
| 4 | A profile, through the AWS CLI | `AWS_PROFILE` |
| 5 | Container credential endpoint | `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or `_FULL_URI`, with `AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]` |
| 6 | Instance metadata, IMDSv2 only | off with `AWS_EC2_METADATA_DISABLED=true` |
| 7 | The AWS CLI's own default | `aws configure export-credentials` (AWS CLI 2.9 or newer) |

`--assume-role ARN` takes on a role first. The container endpoint has to be
`https`, this machine, or one of the addresses of the container services.

Regions are those the account has enabled, or those of them given with
`--region`. A named region that the account has not enabled is a warning and is
not read. A service that can not be found in a region is a warning too, except
Bedrock and SageMaker, which some regions do not offer. The
first `--region`, else `AWS_REGION` or `AWS_DEFAULT_REGION`, is where the account
is asked who it is. The region of a CLI profile is not read, so a profile of the
China or GovCloud partition needs one of these to be set.

## Smallest role

`kestrel permissions aws` prints an IAM policy with only the actions that are
used. The AWS managed policy `SecurityAudit` may cover them: most of the names
were compared with it, not those for aliases, function addresses and registry
scanning, and it has not been tried. `--sample-data` also needs `s3:GetObject` and
`s3:ListBucket`, and `kms:Decrypt` for objects encrypted with a KMS key.
`--assume-role` needs `sts:AssumeRole` for the caller.

## What is read

Lambda function code, layers, secret values and object contents (without
`--sample-data`) are never asked for. Variables of functions and tasks are read to
find secrets; only the name of a variable and a public access key id are kept.

| Service | What is read | Permission |
|---|---|---|
| bedrock-agent | the role and guardrail of an agent | `bedrock:GetAgent` |
| bedrock-agent | agents | `bedrock:ListAgents` |
| bedrock | logging of model calls | `bedrock:GetModelInvocationLoggingConfiguration` |
| bedrock | custom models | `bedrock:ListCustomModels` |
| cloudtrail | audit trails | `cloudtrail:DescribeTrails` |
| cloudtrail | what a trail records | `cloudtrail:GetEventSelectors` |
| cloudtrail | whether a trail is recording | `cloudtrail:GetTrailStatus` |
| cloudtrail | recent changes, for watching | `cloudtrail:LookupEvents` |
| config | configuration recording | `config:DescribeConfigurationRecorderStatus` |
| dynamodb | point-in-time recovery | `dynamodb:DescribeContinuousBackups` |
| dynamodb | encryption and protection of a table | `dynamodb:DescribeTable` |
| dynamodb | table policy | `dynamodb:GetResourcePolicy` |
| dynamodb | tables | `dynamodb:ListTables` |
| ec2 | network flow logs | `ec2:DescribeFlowLogs` |
| ec2 | machine images | `ec2:DescribeImages` |
| ec2 | machines | `ec2:DescribeInstances` |
| ec2 | internet gateways | `ec2:DescribeInternetGateways` |
| ec2 | subnet firewalls | `ec2:DescribeNetworkAcls` |
| ec2 | find the enabled regions | `ec2:DescribeRegions` |
| ec2 | routes to the internet | `ec2:DescribeRouteTables` |
| ec2 | firewalls | `ec2:DescribeSecurityGroups` |
| ec2 | whether a snapshot is public | `ec2:DescribeSnapshotAttribute` |
| ec2 | disk snapshots | `ec2:DescribeSnapshots` |
| ec2 | subnets | `ec2:DescribeSubnets` |
| ec2 | disks | `ec2:DescribeVolumes` |
| ec2 | networks | `ec2:DescribeVpcs` |
| ec2 | default disk encryption | `ec2:GetEbsEncryptionByDefault` |
| ecr | image repositories | `ecr:DescribeRepositories` |
| ecr | which repositories the registry scans | `ecr:GetRegistryScanningConfiguration` |
| ecr | repository policy | `ecr:GetRepositoryPolicy` |
| ecs | network settings of services | `ecs:DescribeServices` |
| ecs | images, roles and settings of tasks | `ecs:DescribeTaskDefinition` |
| ecs | container clusters | `ecs:ListClusters` |
| ecs | services | `ecs:ListServices` |
| eks | endpoint, logging and issuer | `eks:DescribeCluster` |
| eks | roles of node groups | `eks:DescribeNodegroup` |
| eks | the role of a service account | `eks:DescribePodIdentityAssociation` |
| eks | Kubernetes clusters | `eks:ListClusters` |
| eks | node groups | `eks:ListNodegroups` |
| eks | service accounts with a role | `eks:ListPodIdentityAssociations` |
| elasticloadbalancing | listening ports and TLS | `elasticloadbalancing:DescribeListeners` |
| elasticloadbalancing | load balancers | `elasticloadbalancing:DescribeLoadBalancers` |
| elasticloadbalancing | where traffic goes | `elasticloadbalancing:DescribeTargetGroups` |
| elasticloadbalancing | registered targets | `elasticloadbalancing:DescribeTargetHealth` |
| guardduty | whether detection is on | `guardduty:GetDetector` |
| guardduty | threat detection | `guardduty:ListDetectors` |
| iam | ask for the credential report | `iam:GenerateCredentialReport` |
| iam | when a key was used | `iam:GetAccessKeyLastUsed` |
| iam | users, groups, roles and policies | `iam:GetAccountAuthorizationDetails` |
| iam | password policy | `iam:GetAccountPasswordPolicy` |
| iam | root MFA and keys | `iam:GetAccountSummary` |
| iam | MFA, passwords and key ages | `iam:GetCredentialReport` |
| iam | access key ids | `iam:ListAccessKeys` |
| iam | outside identity providers | `iam:ListOpenIDConnectProviders` |
| kms | who manages a key | `kms:DescribeKey` |
| kms | who may use a key | `kms:GetKeyPolicy` |
| kms | key rotation | `kms:GetKeyRotationStatus` |
| kms | keys | `kms:ListKeys` |
| lambda | who may invoke a function or an alias of it | `lambda:GetPolicy` |
| lambda | aliases, which have policies of their own | `lambda:ListAliases` |
| lambda | function addresses, with those of aliases | `lambda:ListFunctionUrlConfigs` |
| lambda | functions, their roles and variables | `lambda:ListFunctions` |
| rds | whether a cluster snapshot is public | `rds:DescribeDBClusterSnapshotAttributes` |
| rds | cluster snapshots | `rds:DescribeDBClusterSnapshots` |
| rds | database clusters | `rds:DescribeDBClusters` |
| rds | database instances | `rds:DescribeDBInstances` |
| rds | whether a snapshot is public | `rds:DescribeDBSnapshotAttributes` |
| rds | database snapshots | `rds:DescribeDBSnapshots` |
| s3 | bucket access list | `s3:GetBucketAcl` |
| s3 | default encryption | `s3:GetEncryptionConfiguration` |
| s3 | the region of a bucket | `s3:GetBucketLocation` |
| s3 | access logging | `s3:GetBucketLogging` |
| s3 | bucket policy | `s3:GetBucketPolicy` |
| s3 | whether a bucket policy is public | `s3:GetBucketPolicyStatus` |
| s3 | versioning | `s3:GetBucketVersioning` |
| s3 | read the start of sampled objects (only with `--sample-data`) | `s3:GetObject` |
| s3 | read sampled objects that are encrypted with a KMS key (only with `--sample-data`) | `kms:Decrypt` |
| s3 | public access block of a bucket | `s3:GetBucketPublicAccessBlock` |
| s3 | buckets | `s3:ListAllMyBuckets` |
| s3 | list objects to sample (only with `--sample-data`) | `s3:ListBucket` |
| s3control | public access block of the account | `s3:GetAccountPublicAccessBlock` |
| sagemaker | settings of a notebook | `sagemaker:DescribeNotebookInstance` |
| sagemaker | model endpoints | `sagemaker:ListEndpoints` |
| sagemaker | notebooks | `sagemaker:ListNotebookInstances` |
| secretsmanager | who may read a secret | `secretsmanager:GetResourcePolicy` |
| secretsmanager | secret names and rotation, never a value | `secretsmanager:ListSecrets` |
| sns | topic policy and encryption | `sns:GetTopicAttributes` |
| sns | topics | `sns:ListTopics` |
| sqs | queue policy and encryption | `sqs:GetQueueAttributes` |
| sqs | queues | `sqs:ListQueues` |
| sts | take on the role to scan with (only with `--assume-role`) | `sts:AssumeRole` |

With `--sample-data`, at most 50 text-like objects of each bucket are sampled, the
first 256 KiB of each with a ranged read, in the region of the bucket. Archived
objects can not be read and are counted as skipped, so a bucket that holds only
archived objects reads as not sampled.

## Identities and access

Users, groups, roles and their inline, attached and group policies, permission
boundaries and trust policies go to the evaluator in `internal/aws/policy`
together with the policies of buckets, keys, secrets, tables, queues, topics,
functions and repositories. It adds `CAN_ASSUME`, `CAN_READ`, `CAN_WRITE` and
`CONTROLS`. Service control and resource control policies of an organisation are
not read, so an allow may be refused by one of them.

An edge therefore says what the policies that were read allow. In particular:

- An administrator has `admin: true` and `escalates: false`: there is nothing more
  to gain.
- `escalates` follows the methods published by Rhino Security Labs and
  pathfinding.cloud. Taking over code that already runs (changing a function, a
  command on a machine, updating a stack) counts only when a powerful role trusts
  that service: one with full control or a way to it, or one whose policies were
  not all read. It does not check that such a function, machine or stack exists,
  and not which role it has. Handing a role to a new service (`iam:PassRole`)
  draws `CAN_ASSUME` whatever the role can do.
- Removing or replacing a permissions boundary counts only for the identity's own
  boundary, and only when more lies behind it.
- `assumable_by_anyone` is also said of a role that trusts a shared OpenID Connect
  provider (the list AWS publishes, among them GitHub, GitLab, Terraform Cloud,
  Buildkite and Cognito) without holding the claim that names the owner, and of a
  provider named without registration (Google, Amazon, Facebook) without the
  app's id. Any other issuer is taken to belong to one organisation. A Cognito
  identity pool that lets guests in is not recognised.
- A trust held only to the person who started a run (`actor`, `user_login`) marks
  the access as conditional. One held to a reusable workflow
  (`job_workflow_ref`) counts as limited, as AWS accepts it, although any
  repository can call a public workflow.
- The resources a policy names are tried one by one, up to 256 names for one
  permission on one store. Past that, access is marked conditional and the scan
  warns.
- A statement for a function's web address counts only when the addresses were
  read and all ask for the same kind of sign-in.
- A role gets no data edges when only services that hand its credentials to
  nobody trust it, such as AWS Backup or Config.
- KMS grants, S3 access points and VPC endpoint policies are not evaluated.
- An identity that reaches more than 200 stores of a type gets one edge to the
  account with `all_of` only when it reaches all of them, and never for databases,
  because database servers are not given to the evaluator. `CAN_ASSUME` has no
  such limit: 1,000 roles that may all assume each other make about a million
  edges.

Instances reach their role through the instance profile (`RUNS_AS`), and so do
functions, ECS services, notebooks and agents through their role. A role's
`federated_subjects` come from its trust policy, and for EKS Pod Identity from the
associations of each cluster (`endpoint:<API host> system:serviceaccount:<namespace>:<name>`).

## Exposure

An answer of "reachable from the internet" needs every step; one closed step is
enough for "not reachable"; a step that could not be read gives unknown. When a
resource is reachable for certain but one of its groups was not read, the list of
open ports is left unknown, because more may be open.

| Resource | Steps |
|---|---|
| Instance | running, a public IPv4 address on any of its private addresses or an IPv6 address, a security group that lets every address in, a route of its subnet to an internet gateway, and a network ACL that lets it in and lets the answer out |
| Load balancer (ALB, NLB) | internet-facing, a listener on the port, and the same steps with its subnets and groups; `dualstack-without-public-ipv4` has no public IPv4 |
| RDS instance | publicly accessible, and the same steps with its port |
| ECS service | `awsvpc`, and the same steps with its groups, or the VPC's default group when it names none. Without a public IPv4 address, a subnet with IPv6 that would let the tasks be reached gives unknown, because their addresses are not read |
| EKS cluster | public API endpoint whose allowed ranges cover every address |
| Function | see below |
| Bucket | public through its access list or its policy, after the Block Public Access settings |

Every address means `0.0.0.0/0` or `::/0`, or any set of ranges that together
leaves none out, such as two halves. The ranges of the security groups of one
interface add up. A network ACL takes its rules in order, and a port is decided
when the ranges allowed, or those denied, come to cover every address.

A function is `internet_exposed` when one of its addresses, its own or that of an
alias, needs no authentication and the policy of the function or of that alias
gives everyone both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`.
AWS asks for both of addresses made since October 2025, and calls to such an
address without them are refused. For an older address that gives only the first,
the answer is unknown and `exposure_reason` says so. A function is `public` when
anyone can invoke it: through such an address, through a signed (`AWS_IAM`)
address that any AWS account may call, or through the API.

Load balancers get `ROUTES_TO` their registered targets (all but those that are
draining), and ECS services behind a target group are linked too.

`scan_target` of a machine is the newest completed snapshot of its root volume, or
else its image when the account owns it.

## What is judged

| Rule | Severity | What is wrong |
|---|---|---|
| AWS-IAM-001 | HIGH | Root user has no MFA |
| AWS-IAM-002 | HIGH | Root user has an access key |
| AWS-IAM-003 | HIGH | User can sign in to the console without MFA |
| AWS-IAM-004 | MEDIUM | Active access key is older than 90 days |
| AWS-IAM-005 | MEDIUM | Active access key has not been used for 45 days |
| AWS-IAM-006 | MEDIUM | Console password has not been used for 45 days |
| AWS-IAM-007 | MEDIUM | User or role has full control of the account |
| AWS-IAM-008 | HIGH | User or role can give itself more rights |
| AWS-IAM-009 | CRITICAL | Role can be assumed by anyone |
| AWS-IAM-010 | MEDIUM | Every service account of a cluster can take on the role |
| AWS-IAM-011 | MEDIUM | Password policy allows passwords shorter than 14 characters |
| AWS-IAM-012 | LOW | Password policy allows old passwords to be used again |
| AWS-IAM-013 | MEDIUM | A policy that allows every action on every resource is attached |
| AWS-S3-001 | CRITICAL | Bucket is open to anyone |
| AWS-S3-002 | MEDIUM | Bucket does not block public access |
| AWS-S3-003 | MEDIUM | Account does not block public access to buckets |
| AWS-S3-004 | LOW | Bucket accepts requests without TLS |
| AWS-S3-005 | LOW | Bucket keeps no earlier versions |
| AWS-S3-006 | HIGH | Bucket has no default encryption |
| AWS-EC2-001 | HIGH | Security group lets every IPv4 address reach SSH or RDP |
| AWS-EC2-011 | HIGH | Security group lets every IPv6 address reach SSH or RDP |
| AWS-EC2-002 | HIGH | Security group lets anyone reach a database port |
| AWS-EC2-003 | MEDIUM | Default security group has rules |
| AWS-EC2-004 | LOW | Network ACL lets every IPv4 address reach SSH or RDP |
| AWS-EC2-005 | MEDIUM | Instance accepts metadata requests without a session |
| AWS-EC2-006 | MEDIUM | Volume is not encrypted |
| AWS-EC2-007 | LOW | New volumes are not encrypted by default |
| AWS-EC2-008 | CRITICAL | Disk snapshot is public |
| AWS-EC2-009 | HIGH | Machine image is public |
| AWS-EC2-010 | LOW | VPC has no flow logs |
| AWS-ELB-001 | MEDIUM | Internet-facing load balancer serves plain HTTP |
| AWS-ELB-002 | MEDIUM | Load balancer accepts TLS older than 1.2 |
| AWS-RDS-001 | CRITICAL | Database can be reached from the internet |
| AWS-RDS-002 | MEDIUM | Database has a public address |
| AWS-RDS-003 | MEDIUM | Database is not encrypted |
| AWS-RDS-004 | LOW | Database has no backups |
| AWS-RDS-005 | CRITICAL | Database snapshot is public |
| AWS-LAM-001 | CRITICAL | Function can be invoked by anyone |
| AWS-LAM-002 | MEDIUM | Function uses a runtime that gets no more security updates |
| AWS-ECS-001 | HIGH | Task runs a privileged container |
| AWS-EKS-001 | HIGH | Cluster API is open to the internet |
| AWS-EKS-002 | MEDIUM | Cluster does not write an audit log |
| AWS-ECR-001 | CRITICAL | Image repository is open to anyone |
| AWS-ECR-002 | LOW | Images are not scanned when they are pushed |
| AWS-SEC-001 | CRITICAL | Secret can be read by anyone |
| AWS-SEC-002 | LOW | Secret is not rotated |
| AWS-KMS-001 | LOW | Key is not rotated |
| AWS-KMS-002 | CRITICAL | Key can be used by anyone |
| AWS-MSG-001 | CRITICAL | Queue or topic is open to anyone |
| AWS-LOG-001 | HIGH | No trail records the management events of every region |
| AWS-LOG-002 | MEDIUM | Audit log files can be changed without notice |
| AWS-LOG-003 | LOW | Audit log files are not encrypted with a KMS key |
| AWS-LOG-004 | MEDIUM | AWS Config does not record in every region |
| AWS-LOG-005 | LOW | Bucket of the audit log has no access logging |
| AWS-LOG-006 | MEDIUM | Threat detection is off in a region |
| AWS-AI-001 | MEDIUM | Notebook reaches the internet directly |
| AWS-AI-002 | LOW | Calls to models are not logged |
| AWS-AI-003 | MEDIUM | Agent has no guardrail |

A rule does not apply to a resource that can not have what it asks about: backups
of a member of a database cluster (the cluster is judged), the runtime of a
function that is a container image, TLS of a load balancer without a web or TLS
listener, rotation of a key that AWS can not rotate, and the files of a trail
where there is no trail. A rule names a compliance control only when its finding
fails that control by itself.

The settings judged are read as follows. `tls_required` needs a deny for every
principal, with no other condition, that covers all objects of a bucket and at
least reads and writes; one written with `NotPrincipal`, `NotAction` or
`NotResource` leaves it unknown. Scan on push follows the scanning rules of the
registry where it has any, or uses enhanced scanning, and the setting of the
repository otherwise. An administrator is reported by AWS-IAM-007 and not by
AWS-IAM-008.

## Activity log

`kestrel watch aws` asks CloudTrail `LookupEvents` in every scanned region and in
the region that records global services (IAM, STS) for write events and console
sign-ins, two requests a second in a region. At most 2,000 events of each search
in a region are read; older ones are left out with a warning. CloudTrail keeps 90
days.

## Not covered or approximated

- Organisation policies (SCPs, RCPs), session policies, IAM Access Analyzer.
- Classic load balancers, API Gateway, CloudFront, AWS WAF, Network Firewall,
  Transit Gateway, VPC peering, prefix lists, EFS, ElastiCache, Redshift,
  OpenSearch, Lightsail, App Runner, and other services that are not in the table
  above.
- A rule for part of the addresses, that no other rule completes, does not count:
  a security group that lets in half of the internet is not reported as open, and
  a network ACL that denies some addresses is still open. The rules for security
  groups judge each group by itself, so ranges split between two groups are seen
  in the exposure of a resource and not on either group.
- Only a route for `0.0.0.0/0` or `::/0` counts as a route to an internet
  gateway; routes split into parts do not.
- Whether a program listens on an open port is not known.
- A network load balancer that keeps client addresses also depends on the security
  groups of its targets, which is not worked out.
- ECS tasks without `awsvpc` take the network of their machines, and their
  exposure stays unknown. Tasks that run outside a service are not read.
- A function without a URL is not reported as exposed even when an API gateway or
  load balancer calls it. Policies of numbered versions are not read.
- Functions packaged as container images have no image reference.
- The access list of a bucket is reduced to whether it names everyone; which right
  it grants is not passed to the evaluator, so that edge is conditional.
- Multi-region access points, S3 access points and object ownership settings.
- Whether a snapshot is public is read for at most 2,000 snapshots of a region.
- AWS managed KMS keys have no node.
- A trail counts when it is multi-region, is recording and records all management
  events, with no event source left out. Trails of an organisation are read as far as the account may ask.
- Public RDS snapshots are those made by hand whose `restore` attribute holds `all`.
- Not confirmed against AWS: the name `<root_account>` of the root row in the
  credential report (without it the account summary says whether root has keys);
  that an absent `loggingConfig` means model logging is off; that an absent
  `ResourcePolicy` of a secret means it has none.
- Not confirmed against AWS: whether a function address made before October 2025
  still works without `lambda:InvokeFunction` (the day in that month is not
  stated either, so 1 November 2025 is taken); how the filters of registry
  scanning match names beyond the examples AWS gives.

## Emulator

`KESTREL_AWS_ENDPOINT=http://127.0.0.1:PORT go test -run TestEmulator ./internal/aws/`
puts a small account into moto (`motoserver/moto`) and scans it. It is skipped
without the variable, and refuses an address that is not on this machine.

moto showed the public bucket, the exposed instance, its role and the private
bucket the role reads, sampled card numbers, a load balancer and its target, and
settings of most services above. The reading of function addresses and aliases,
of registry scanning and of address ranges in parts has not been run against it.

moto does not answer `LookupEvents` or the EKS Pod Identity operations, lists the
snapshots and images of other owners when asked for one's own, gives trails no
event selectors until they are set, leaves out the scheme of a load balancer made
without one, puts `FunctionUrlAuthType` outside the condition of a function's
policy, and returns no default encryption for a new bucket.
