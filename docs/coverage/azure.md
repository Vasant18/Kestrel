# Azure coverage

`kestrel scan azure` reads one subscription, or with `--all-subscriptions` every
subscription the login can see. It only reads. The list of requests it can send is
in `internal/azure/ops.go`; a request that is not on it, or whose method, host or
path differ, is not signed or sent.

It has been tested against documented answers, served by a local test server, not
against a real Azure account. There is no emulator test.

## Sign-in

The first of these that is configured is used. A credential that is configured and
refused ends the sign-in; the next one is not tried.

| Order | Credential | Settings |
|---|---|---|
| 1 | Client secret | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` |
| 2 | Federated token file | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_FEDERATED_TOKEN_FILE` |
| 3 | Managed identity, only with `--managed-identity` | the machine's metadata service, or `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`; `AZURE_CLIENT_ID` picks a user-assigned identity |
| 4 | Azure CLI | `az account get-access-token` |

Client certificates are not supported.

The subscription is `--subscription`, then `AZURE_SUBSCRIPTION_ID`, then the one
the Azure CLI is set to, then the only one there is.

The cloud is `--cloud` or `AZURE_CLOUD`: `AzureCloud` (the default),
`AzureUSGovernment` or `AzureChinaCloud`. Without either,
`AZURE_AUTHORITY_HOST` picks it. Each cloud has a fixed list of hosts, and a
credential goes to no other. That a token for blob data has the same audience in
the national clouds is not confirmed.

## Smallest role

The built-in **Reader** role covers a scan. `kestrel permissions azure` prints a
custom role with only the actions that are used; put your subscription in
`AssignableScopes` and create it with `az role definition create`.
`--sample-data` also needs **Storage Blob Data Reader**, and the storage
account's firewall has to let the scanner in.

## What is read

| Service | What | Permission |
|---|---|---|
| Subscriptions | name; the list of subscriptions | `Microsoft.Resources/subscriptions/read` |
| Compute | virtual machines and their power state, scale sets, disks, snapshots | `Microsoft.Compute/{virtualMachines,virtualMachineScaleSets,disks,snapshots}/read` |
| Network | interfaces, public addresses, security groups, virtual networks, load balancers, application gateways, network watchers and flow logs | `Microsoft.Network/.../read` |
| Storage | accounts, blob service settings, containers | `Microsoft.Storage/storageAccounts/read`, `.../blobServices/read`, `.../blobServices/containers/read` |
| Blob data, `--sample-data` | lists of blobs and the first 256 KiB of at most 50 per container | data action `.../blobServices/containers/blobs/read` |
| SQL | servers, firewall rules, Entra administrators, auditing, encryption protector, databases and their encryption | `Microsoft.Sql/servers/.../read` |
| PostgreSQL, MySQL (flexible servers) | servers, firewall rules, two TLS settings, and the Entra administrators of PostgreSQL | `Microsoft.DBforPostgreSQL/flexibleServers/.../read`, `Microsoft.DBforMySQL/flexibleServers/.../read` |
| Cosmos DB | accounts | `Microsoft.DocumentDB/databaseAccounts/read` |
| Key Vault | each vault's settings, access policies and diagnostic settings | `Microsoft.KeyVault/vaults/read`, `Microsoft.Insights/diagnosticSettings/read` |
| App Service, Functions | apps and `config/web` | `Microsoft.Web/sites/read`, `Microsoft.Web/sites/config/read` |
| Containers | Container Apps and environments, Container Instances, AKS, Container Registry | the `read` of each |
| AI | Azure OpenAI and AI services accounts, Machine Learning workspaces | the `read` of each |
| Messaging | Service Bus and Event Hubs namespaces | the `read` of each |
| Identity | user-assigned identities and federated credentials, role assignments, role definitions, deny assignments | `Microsoft.ManagedIdentity/...`, `Microsoft.Authorization/.../read` |
| Monitoring | activity log alerts, the subscription's diagnostic settings, Defender plans, the activity log | `Microsoft.Insights/...`, `Microsoft.Security/pricings/read` |

No secret, key or connection string is asked for. Secrets, keys and certificates
in Key Vault are not listed, so a vault is one resource and their names are not
known. Variables of Container Apps and Container Instances are checked in memory
and only the names of those that look like secrets are kept.

**App settings of App Service and Functions are not read**: Azure gives them out
only through a POST action that Reader does not have. A secret in an app setting
is not found.

## Identities and access

- An identity's node is `identity:azure:<object id>` in lower case. This is the
  principal id of role assignments, so the same identity seen from two
  subscriptions is one node.
- `sign_in_name` of a managed identity is its client id. It is not known for
  system-assigned identities, which can not have federated credentials.
- `federated_subjects` are `<issuer without https://> <subject>` of the federated
  credentials of user-assigned identities. A subject with `*` or `?` is left out,
  because Azure compares subjects letter for letter. Credentials of app
  registrations are in Microsoft Graph and are not read.
- **Microsoft Graph is not used.** Users, groups and applications are named by
  their object id, group members are not known, and a right given to a group is
  shown for the group only. A path from a user through a group is not found. Such
  identities are stubs: they can be part of a path, and posture rules do not judge
  them. Whether a user has a second
  factor is not known, so PATH-011 (an administrator with only a password) is not
  judged for Azure.
- `admin` means a role with the action `*`, at the subscription or above, that
  may also write role assignments (Owner does). `escalates` means the identity can
  write role assignments or role definitions at some scope and is not an
  administrator already: an administrator has `escalates: false`. Elevating access
  to the root is left out, because Azure grants it only to Global Administrators
  of Entra ID, whatever a role says.
- A right that hangs on a condition of an assignment, or on a deny assignment that
  may not apply, is neither had nor not had: `admin` or `escalates` is left out,
  and the `CONTROLS` edge is conditional.
- The counts of subscription owners include an Owner assignment that carries a
  condition, which limits what its holder may grant and not that they own.
- With several subscriptions, the `admin` and `escalates` of a managed identity
  speak of its own subscription, and those of a user, group or application come
  from one of the subscriptions. The `CONTROLS` and data edges of all of them are
  kept.
- `CAN_READ` and `CAN_WRITE` come from data actions, and for storage accounts,
  Cosmos DB, Service Bus and Event Hubs also from the right to list keys while keys
  are accepted. A key vault governed by access policies is judged by its policies,
  and by who may write them.
- `CAN_ASSUME`: running a program on a machine, scale set, app, container app or
  container group gives its identities. Writing a scale set, an app, a container
  app or a container group counts as that; deploying a container group again
  has to name its user-assigned identities, so for those the right to assign them
  is needed too. So does adding a federated credential to an identity, or
  attaching it to a resource the principal can create.
- An AKS cluster is controlled by whoever can get its administrator credential,
  or bind cluster roles under Azure RBAC. On a cluster without Entra ID the user
  credential is the administrator's, and so the right to list it, or to run
  commands on the cluster, controls it too. With Entra ID a command runs as its
  caller, and the right to run one adds nothing.
- Deny assignments are read and applied. A deny with excluded principals that may
  be groups, and a role assignment with a condition, make the edge conditional.
  When deny assignments can not be read, the scan says so, and rights may be
  overstated.
- A principal that reaches more than 200 stores of a type gets one edge to the
  subscription with `all_of` only when it reaches every node of that type in the
  subscription. Otherwise each store has its own edge.

## Exposure

- A virtual machine is exposed when it has a public address, or a public load
  balancer forwards to it, and the security groups of its subnet and of its
  interface both let any internet address in on a port. Rules are applied in
  priority order, IPv4 and IPv6 apart; only sources `*`, `Internet`, `0.0.0.0/0`,
  `::/0` (and `/1`) count as the internet, and a deny closes a port only when it
  covers the whole family. Without any group a Standard address blocks and a
  Basic one does not.
- A load balancer rule with a floating address is judged with the balancer's
  public address as the destination. A pool member given by address is the
  machine with that address in that network; an address that is no machine that
  was read is a warning.
- A machine behind an application gateway is reached through the gateway's
  `ROUTES_TO` edge and is not itself exposed. The security group of the
  gateway's subnet may name the subnet or the gateway's public address.
- A storage container is public when it allows anonymous reading, the account does
  not forbid it (an account that does not say is taken to allow it), and the
  account's firewall allows any network.
- A database is exposed when it has a public endpoint and its firewall ranges
  cover half of the IPv4 addresses or more (Cosmos DB: its IP rules do, or it has
  no IP rule and no network filter).
- An app is exposed when it has public access and its access restrictions let any
  address in; a container app when its ingress is external, its environment is
  not internal and no list of allowed addresses is set; an AKS API server when it
  is public with no authorized ranges, or ranges that cover half of IPv4.
- For Key Vault, storage, AI services and registries, "the firewall lets every
  address in" (`azure_any_network`) is kept apart from `internet_exposed`, because
  a caller still has to sign in. A firewall that denies by default is open all the
  same when its address rules cover half of IPv4.
- A premium file share account (`FileStorage`) has no blob service, which is not
  asked.

## What is judged

| Rule | Severity | Finding | CIS Azure 3.0.0 |
|---|---|---|---|
| AZURE-IAM-001 | MEDIUM | A custom role allows every action | 2.23 |
| AZURE-IAM-002 | MEDIUM | More than three principals own the subscription | |
| AZURE-IAM-003 | HIGH | An application or managed identity owns the subscription | |
| AZURE-IAM-004 | HIGH | A managed identity has full control of the subscription | |
| AZURE-IAM-005 | HIGH | A managed identity can grant itself more rights | |
| AZURE-IAM-006 | HIGH | A pull request can sign in as a managed identity | |
| AZURE-STG-001 | CRITICAL | Storage container is open to anyone | 4.17 |
| AZURE-STG-002 | MEDIUM | Storage account allows anonymous access to be turned on | 4.17 |
| AZURE-STG-003 | MEDIUM | Storage account accepts plain HTTP | 4.1 |
| AZURE-STG-004 | MEDIUM | Storage account accepts old TLS versions | 4.15 |
| AZURE-STG-005 | LOW | Storage account accepts its shared keys | |
| AZURE-STG-006 | MEDIUM | Storage account can be reached from any network | 4.7 |
| AZURE-STG-007 | LOW | Deleted blobs can not be brought back | 4.10 |
| AZURE-STG-008 | LOW | Storage account has public network access on | 4.6 |
| AZURE-DB-001 | HIGH | SQL server accepts connections from any address | 5.1.2 |
| AZURE-DB-002 | MEDIUM | Database lets in the resources of any Azure customer | |
| AZURE-DB-003 | MEDIUM | SQL server auditing is off | 5.1.1 |
| AZURE-DB-004 | LOW | SQL audit records are kept for 90 days or less | 5.1.6 |
| AZURE-DB-005 | MEDIUM | SQL server has no Entra administrator | 5.1.4 |
| AZURE-DB-006 | HIGH | SQL database is not encrypted at rest | 5.1.5 |
| AZURE-DB-007 | LOW | SQL server's encryption key is managed by the service | 5.1.3 |
| AZURE-DB-008 | HIGH | PostgreSQL server accepts connections without TLS | 5.2.1 |
| AZURE-DB-009 | MEDIUM | MySQL server accepts old TLS versions | 5.3.2 |
| AZURE-DB-010 | LOW | Cosmos DB account accepts its keys | |
| AZURE-DB-011 | HIGH | Database accepts connections from any address | |
| AZURE-DB-012 | HIGH | Cosmos DB account can be reached from any network | 5.4.1 |
| AZURE-DB-013 | MEDIUM | PostgreSQL server lets in the resources of any Azure customer | 5.2.5 |
| AZURE-DB-014 | MEDIUM | PostgreSQL server has no Entra administrator | |
| AZURE-DB-015 | HIGH | MySQL server accepts connections without TLS | 5.3.1 |
| AZURE-DB-016 | MEDIUM | Database accepts old TLS versions | |
| AZURE-KV-001 | MEDIUM | Key vault can be purged | 3.3.5 |
| AZURE-KV-002 | LOW | Key vault uses access policies instead of roles | 3.3.6 |
| AZURE-KV-003 | MEDIUM | Key vault can be reached from any network | |
| AZURE-KV-004 | MEDIUM | Key vault access is not logged | 6.1.4 |
| AZURE-NET-001 | HIGH | Machine accepts SSH from the internet | 7.2 |
| AZURE-NET-002 | CRITICAL | Machine accepts every TCP port from the internet | |
| AZURE-NET-003 | MEDIUM | Network security group lets the internet reach SSH | 7.2 |
| AZURE-NET-004 | LOW | Network has no flow logs | 6.1.5 |
| AZURE-NET-005 | LOW | Flow logs are kept for 90 days or less | 7.5 |
| AZURE-NET-006 | HIGH | Machine accepts RDP from the internet | 7.1 |
| AZURE-NET-007 | MEDIUM | Network security group lets the internet reach RDP | 7.1 |
| AZURE-NET-008 | MEDIUM | Network security group lets the internet reach database ports | |
| AZURE-VM-001 | MEDIUM | Linux machine accepts SSH passwords | |
| AZURE-VM-002 | LOW | Machine starts without secure boot | |
| AZURE-VM-003 | LOW | Attached disk is encrypted with a key of the platform | 8.3 |
| AZURE-VM-004 | LOW | Disk can be exported over the public network | |
| AZURE-VM-005 | LOW | Unattached disk is encrypted with a key of the platform | 8.4 |
| AZURE-APP-001 | MEDIUM | App accepts plain HTTP | 9.1 |
| AZURE-APP-002 | MEDIUM | App accepts old TLS versions | 9.4 |
| AZURE-APP-003 | MEDIUM | App accepts uploads over plain FTP | 9.3 |
| AZURE-APP-004 | MEDIUM | Remote debugging of an app is on | |
| AZURE-AKS-001 | HIGH | Kubernetes API server is open to any address | |
| AZURE-AKS-002 | MEDIUM | Cluster has local accounts that bypass Entra ID | |
| AZURE-AKS-003 | HIGH | Cluster runs without Kubernetes role-based access control | |
| AZURE-AKS-004 | MEDIUM | Cluster does not enforce network policies | |
| AZURE-ACR-001 | HIGH | Anyone can pull images from the registry | |
| AZURE-ACR-002 | MEDIUM | Registry's admin user is on | |
| AZURE-AI-001 | MEDIUM | AI service can be reached from any network | |
| AZURE-AI-002 | MEDIUM | AI service accepts its keys | |
| AZURE-MSG-001 | LOW | Message namespace accepts shared access keys | |
| AZURE-MSG-002 | MEDIUM | Message namespace accepts old TLS versions | |
| AZURE-LOG-001 | MEDIUM | Activity log is not exported | 6.1.1 |
| AZURE-LOG-002 | LOW | Activity log export leaves categories out | 6.1.2 |
| AZURE-LOG-003 | LOW | Sensitive changes raise no alert | |
| AZURE-DEF-001 | LOW | Defender plans are on the free tier | |

A rule of this table covers part of a control at most.

## Activity log

`kestrel watch azure` reads the Administrative and Policy entries of the activity
log, which Azure keeps for 90 days. An action is the resource provider, a colon
and the rest of the operation name, all in lower case:
`microsoft.authorization:roleassignments/write`. Entries that only say an
operation started or was accepted are left out. An entry that names no category
is kept; one without an id, a time or an operation is counted in a warning. The
actor is
`identity:azure:<object id>` when the entry has the object id, else the caller.
Multi-factor sign-in is read from the entry's claims; the user agent is not in the
log. Data plane operations, such as reads of blobs, are not in the activity log.

## Not covered or approximated

- A service or an API version that a cloud does not have
  (`NoRegisteredProviderFound`) is a warning, because the answer does not say that
  the subscription holds nothing of the kind.
- Access restrictions of App Service and Container Apps count as open only when
  one entry names every address; blocks that add up to all of it are not summed.
- A disk that is being uploaded or has a download link open is judged by neither
  rule about the key of attached and unattached disks.
- Running commands on a cluster without Entra ID is taken to run as its
  administrator; Microsoft's pages do not say which identity it runs as.
- Whether deploying a container group again needs the right to assign its
  user-assigned identities is inferred from how Azure checks linked resources,
  and was not tried.
- Management groups are not listed. Assignments and custom roles that the
  subscription's lists return from above are used. That the unfiltered list of
  role assignments holds those of management groups and of everything below is
  not confirmed.
- Deployment slots, basic publishing credentials and App Service authentication.
  An exposed app may still ask its users to sign in.
- Single-server PostgreSQL and MySQL, SQL Managed Instance, Synapse, Redis,
  Azure Files, queues and tables.
- Cosmos DB's own data roles, and database users inside any server.
- Firewalls of Service Bus and Event Hubs namespaces, Azure Firewall, web
  application firewall policies, route tables, network peering, private
  endpoints and service endpoints, and the effective rules Azure computes.
- Flexible scale sets without a machine profile have no exposure of their own;
  their machines are judged one by one. Addresses of single instances of a scale
  set are not listed.
- A scale set has one `instance_id` for the set, so a Kubernetes node is not
  joined to it.
- Disks can not be handed to a vulnerability scanner.
- A system-assigned identity has no client id in what is read.
- An image named by tag is `image:ref:<reference>`; only one named by digest is
  the same node as a scanned image.
- The API versions are fixed in the code.
