# Google Cloud coverage

`kestrel scan gcp` reads one project, or with `--all-projects` every project the
login can see. It only reads. The list of requests it can send is in
`internal/gcp/ops.go`; a request that is not on it, or whose method, host or path
differ, is not signed or sent. The only POSTs on the list are `getIamPolicy` and
the reading of audit log entries.

It has been tested against documented answers, served by a local test server, not
against a real Google Cloud project. There is no emulator test.

## Sign-in

The first of these that is there is used. A credential that is configured and does
not work ends the sign-in; the next one is not tried.

| Order | Credential | Settings |
|---|---|---|
| 1 | File named by `GOOGLE_APPLICATION_CREDENTIALS` | a service account key, a user credential, or an external account |
| 2 | Application default file | `$CLOUDSDK_CONFIG` or `~/.config/gcloud/application_default_credentials.json` |
| 3 | Metadata service of the machine | |
| 4 | gcloud | `gcloud auth print-access-token` |

An external account takes its subject token from a file, and may then act as a
service account. A file that asks for a program to be run, or takes the token from
an address or from another cloud, is refused. Every token address in a file has to
be an `https` address on `googleapis.com` and the one operation expected there. A
user's refresh token goes to `oauth2.googleapis.com` whatever the file says. The
requests that get a token are a list of their own, which the scan can not use.

The project is `--project`, then `GOOGLE_CLOUD_PROJECT`, `CLOUDSDK_CORE_PROJECT`
or `GCLOUD_PROJECT`, then the one the service account key or the metadata service
names. `GOOGLE_CLOUD_QUOTA_PROJECT`, or the file's `quota_project_id`, is sent as
the quota project; that needs `serviceusage.services.use` there.

## Smallest role

`kestrel permissions gcp` prints a custom role with only the permissions that are
used, made from the same list. Create it in the organisation so that the policies
above the project can be read. `roles/viewer` together with
`roles/iam.securityReviewer` covers the same, and much more than is used;
`roles/viewer` includes reading log entries and downloading artifacts.

`--sample-data` also needs `storage.objects.list` and `storage.objects.get`.
`kestrel watch gcp` needs `logging.logEntries.list`.

## When something is not read

- A service that is **not turned on** has nothing to read and is not a warning.
- Three things are exceptions, because an API that is off does not say there is
  nothing: the project's own IAM policy (without it nobody's rights are known), the
  log sinks, and the audit log, whose reading then fails.
- An answer that says it is **only part** of a list (`unreachable`, or Cloud SQL's
  `REGION_UNREACHABLE` warning) is a warning.
- A load balancer's backend that is not among those read, such as one in another
  project, is named in a warning.
- A service that is off in the **quota project** says nothing about the scanned
  one, and is a warning.
- A denial is a warning, and what it hides stays unknown: a bucket whose policy was
  not read is neither public nor private.
- That an identity is **not** an administrator is only said when the policies of
  the project, every folder and the organisation, and every role they name, were
  read.
- That it does **not escalate** takes the same, and that every way it could is
  settled: none on a condition, and none through a strong account of this project
  whose policy or rights were not read. For a machine with narrow access scopes it
  is also not said while the scopes let the machine get a token without them.
- Where `allUsers` or `allAuthenticatedUsers` have a role that was not read, on
  the resource or above it, the resource is not said to be closed to anyone.
- When not one request of a scan is answered there is no scan, so that the last
  good one is kept.

## What is read

| Service | What |
|---|---|
| Resource Manager | the project, its folders and organisation, their IAM policies and audit settings, the organisation's domain |
| IAM | service accounts, their user-made keys and policies, the permissions of every role a policy names (custom roles among them) |
| Compute Engine | instances and their metadata, project metadata, disks, snapshots and images with their policies, networks, subnetworks, firewall rules, routes, whether global or regional network firewall policies are attached |
| Load balancing | forwarding rules, HTTP, HTTPS, TCP and SSL proxies, URL maps, backend services and buckets, target pools and instances, managed instance groups, serverless endpoint groups, SSL policies |
| Cloud Storage | buckets and their policies; with `--sample-data` the start of some objects |
| Databases | Cloud SQL instances, BigQuery datasets and their access lists, Firestore and Spanner databases |
| Kubernetes Engine | clusters and node pools, the old and the new endpoint settings |
| Serverless | Cloud Run services (per region) and Cloud Run functions, with their invoker policies |
| Others | Artifact Registry, Secret Manager (never a value), Cloud KMS, Pub/Sub, each with policies; log sinks |
| Vertex AI | endpoints, Workbench instances |

Values of metadata and of variables are looked at for secrets in memory and
dropped; the variable's name is kept. In scripts and cloud-init text only lines
that assign `NAME=value` are looked at. SSH public keys are left out. What the
project's metadata holds reaches every instance; it is kept once, on the project.

## How reach is worked out

**Instances.** Reachable from the internet means a public address, a route to the
internet gateway, and firewall rules that let every address in, by priority, with a
deny first at the same priority. ICMP alone does not count. For a shared network
the rules of the project that holds it are read. An instance in a network with a
network firewall policy, global or of the instance's region, is not said to be
closed.

**Address ranges** are added up, across rules too: `0.0.0.0/1` with `128.0.0.0/1`
is every address, in firewall rules, in Cloud SQL's authorised networks and in
GKE's. A deny closes a port once the denies cover every address; a deny for only
some leaves it open to the rest. Only the firewall rules of one instance are added
up: GCP-NET-001 to 004 judge each rule by itself. A deny for some addresses is not
taken off what a later allow gives.

**Load balancers** with a public address are exposed and lead to their backends.
Without a proxy in between, the instance's firewall has to let the port in as well.
Cloud Armor and Identity-Aware Proxy make the step conditional.

**Buckets** are public when their policy, or with object permissions their access
lists, lets `allUsers` or `allAuthenticatedUsers` read, write or list the objects,
and public access prevention is not enforced on the bucket. The exposure reason
says which: listing shows the names, not the contents, and draws no `CAN_READ`.

**Topics and keys** are public also when anyone may subscribe to the topic, or
sign or decapsulate with the key.

**Cloud Run and functions** are exposed when they take requests from the internet
and anyone may call them. One that requires a signed request is not.

## Who can do what

Bindings of the organisation, folders, project and resource are added up, with the
permissions taken from each role's definition. A condition makes the edge
conditional. `allUsers` and `allAuthenticatedUsers` are identities of their own.

| Right | Edge |
|---|---|
| `iam.serviceAccounts.actAs`, `getAccessToken`, `signJwt`, `signBlob`, `setIamPolicy`, `iam.serviceAccountKeys.create` | `CAN_ASSUME` the service account |
| read or write permissions of a store, or the right to change its policy, granted on the store, the project or above | `CAN_READ`, `CAN_WRITE` |
| Owner, Editor, or setting the project's policy | `CONTROLS` the project |
| the above on the project, `iam.roles.update`, `cloudbuild.builds.create`, `compute.instances.setMetadata` and others | `escalates`, with the list in `escalation` |

An identity is `admin` when it has Owner, or may both set the policy of the project
and delete it. An administrator is not also marked `escalates`: there is nothing
more to gain. The right to change the policy of one kind of store is not an
escalation either, since it gives no control of the project; it shows as
`CAN_READ` and `CAN_WRITE` of the stores.

An identity that reads more than 200 stores of a type gets one edge to the project
only when those are all of the type. A machine's limited identity is judged store
by store.

**Access scopes.** A machine whose token has narrow scopes does not run as its
service account but as that account limited to what the scopes allow, or as nothing
when they allow nothing of use. When the scopes and the account's rights let the
machine get an unlimited token, there is a second, conditional edge to the account.

**Workload identity.** A binding to `serviceAccount:<project>.svc.id.goog[ns/name]`,
or to a `principal://` or `principalSet://` form of a GKE pool, joins the
Kubernetes service account to the identity. Identities of other pools are shown as
external principals; which outside tokens they stand for is not worked out.

## Rules

| Rule | Severity | Raised by | CIS GCP 4.0.0 |
|---|---|---|---|
| GCP-IAM-001 | HIGH | a service account administers the project | 1.5, partly |
| GCP-IAM-002 | MEDIUM | a service account that is not already an administrator can give itself more rights | |
| GCP-IAM-003 | MEDIUM | a service account has user-made keys | 1.4 |
| GCP-IAM-004 | MEDIUM | a key older than 90 days | 1.7 |
| GCP-IAM-005 | CRITICAL | anyone can act as a service account | |
| GCP-IAM-006 | HIGH | every identity of a federation pool may act as an account | |
| GCP-IAM-007 | MEDIUM | users or groups can act as every service account | 1.6 |
| GCP-IAM-008 | MEDIUM | personal mail accounts have roles | 1.1 |
| GCP-GCS-001 | CRITICAL | bucket open to anyone | 5.1 |
| GCP-GCS-002 | CRITICAL | anyone can write to a bucket | 5.1 |
| GCP-GCS-003 | LOW | object permissions still in use | 5.2 |
| GCP-GCS-004 | LOW | public access prevention not enforced on the bucket | |
| GCP-NET-001 | HIGH | firewall rule opens SSH to any address | 3.6 |
| GCP-NET-002 | HIGH | firewall rule opens RDP to any address | 3.7 |
| GCP-NET-003 | HIGH | firewall rule opens a database port | |
| GCP-NET-004 | HIGH | firewall rule opens every port | |
| GCP-NET-005 | LOW | default network exists | 3.1 |
| GCP-NET-006 | MEDIUM | legacy network | 3.2 |
| GCP-NET-007 | LOW | subnetwork without flow logs | 3.8 |
| GCP-NET-008 | MEDIUM | load balancer accepts TLS below 1.2 | |
| GCP-VM-001 | HIGH | default account with every API scope, GKE nodes left out | 4.2 |
| GCP-VM-002 | MEDIUM | default service account, GKE nodes left out | 4.1 |
| GCP-VM-003 | LOW | project SSH keys accepted | 4.3 |
| GCP-VM-004 | MEDIUM | serial port console on | 4.5 |
| GCP-VM-005 | MEDIUM | OS Login off | 4.4 |
| GCP-VM-006 | LOW | IP forwarding on, GKE nodes left out | 4.6 |
| GCP-VM-007 | LOW | vTPM or integrity monitoring off | 4.8 |
| GCP-VM-008 | LOW | public address | 4.9 |
| GCP-VM-009 | LOW | Secure Boot off | |
| GCP-IMG-001 | CRITICAL | snapshot or image open to anyone | |
| GCP-SQL-001 | HIGH | Cloud SQL admits every address | 6.5 |
| GCP-SQL-002 | MEDIUM | Cloud SQL has a public address | 6.6 |
| GCP-SQL-003 | MEDIUM | Cloud SQL accepts plain connections | 6.4 |
| GCP-SQL-004 | MEDIUM | Cloud SQL not backed up | 6.7 |
| GCP-BQ-001 | CRITICAL | dataset open to anyone | 7.1 |
| GCP-GKE-001 | HIGH | control plane open to any address | |
| GCP-GKE-002 | HIGH | legacy authorisation | |
| GCP-GKE-003 | MEDIUM | pods can use the node's identity | |
| GCP-GKE-004 | MEDIUM | nodes use the default service account | |
| GCP-GKE-005 | LOW | network policies not enforced | |
| GCP-GKE-006 | HIGH | password or client certificate accepted | |
| GCP-RUN-001 | MEDIUM | anyone can call a Cloud Run service | |
| GCP-FN-001 | MEDIUM | anyone can call a function | |
| GCP-AR-001 | HIGH | repository open to anyone | |
| GCP-SEC-001 | CRITICAL | secret open to anyone | |
| GCP-KMS-001 | CRITICAL | KMS key open to anyone | 1.9 |
| GCP-KMS-002 | LOW | symmetric key does not rotate within 90 days | 1.10 |
| GCP-PUB-001 | HIGH | topic or subscription open to anyone | |
| GCP-PUB-002 | MEDIUM | push over plain HTTP | |
| GCP-LOG-001 | MEDIUM | data access logs off | 2.1 |
| GCP-LOG-002 | LOW | no sink of the project exports everything | 2.2 |
| GCP-AI-001 | MEDIUM | notebook with a public address | |
| GCP-AI-002 | CRITICAL | notebook open to anyone | |

CIS 1.5 asks that no service account holds an administrator role. Only Owner is
judged, not Editor or the roles whose names end in `Admin`, so a pass is marked as
partly checked.

## Not read, or only approximated

What can make Kestrel report **more** access than there is:

- IAM deny policies and principal access boundaries are not read.
- Organisation policies are not read. Public access prevention set by one is not
  seen, and such a bucket with a public binding is still reported.
- `actAs` counts as taking the account over, without checking that the holder can
  also start something that runs as it.
- A bucket that anyone may only list is public, so a rule about public stores that
  hold sensitive data takes it for one that can be read.
- Cloud Run, functions, snapshots, images and notebooks are judged by which role
  anyone has, not by the role's permissions.

What can make it report **less**, or misjudge reach:

- Firewall policies of folders and of the organisation are not read. They can
  refuse what a network's rules allow, and allow what they refuse.
- Policies on single instances, disks, BigQuery tables, KMS key rings and Spanner
  instances and databases are not read.
- Group membership is not expanded: a group is an identity of its own, and the
  organisation's directory is not read.
- What this project's identities may do in other projects shows when those are
  scanned. A machine with narrow scopes is not followed into them.
- Unmanaged instance groups and endpoint groups that are not serverless are not
  followed; a warning names them.
- A log sink of a folder or the organisation that takes in the project is not seen.
- Whether a person has a second factor is not read, so PATH-011 (an administrator
  with only a password) is not judged for Google Cloud.
- Which account is the company's own is known for the organisation's primary
  domain only. A person at another domain is neither inside nor outside.

Not read at all: App Engine, Cloud Run jobs, Dataproc, Composer, Cloud DNS, API
keys, regional secrets, containers that Compute Engine starts from metadata, and
Cloud Asset Inventory.

## Audit events

`kestrel watch gcp` reads the project's Admin Activity log. An action is
`<serviceName>:<methodName>`. An operation that takes a while is logged at its
start and at its end; the end, which says how it went, is the event. A start that
already failed is kept. Request and response bodies are not read. At most 100,000
entries are read at one time, the newest; older ones are left out with a warning.

## Not confirmed

These come from documentation or inference and were not checked against the real
service: that an instance's metadata value overrides the project's for every key
used; the older `accessNotConfigured` form of a disabled service; the names of the
bucket logging fields; which permission BigQuery asks for reading a dataset's
access list; that signing with a MAC key asks for `useToSign` as other signing
does; and that the closing audit entry of a long operation names the caller and
address as the opening one does. A GKE node is told by its `goog-gke-node` label
and a name that starts with `gke-`. The controls that leave GKE nodes out, and what
4.8 asks, follow the Prowler project's checks, not the benchmark's own text.
