# Kestrel architecture

What a builder needs to start without guessing. `DESIGN.md` says why, and
`docs/coverage.md` lists the services, the API calls and the permissions of each
cloud.

## Packages

| Package | Job | May import (besides the standard library) |
|---|---|---|
| `internal/model` | Shared types, node and edge types, property registry, ids | nothing |
| `internal/sanitize` | Clean untrusted text before output | nothing |
| `internal/classify` | Recognise secrets and personal data in a name or a sample | nothing |
| `internal/workload` | Facts judged the same way for a container and a workload: sensitive mounts, root, privileges, secrets in variables | model, classify |
| `internal/datascan` | Look for personal data and secrets in a sample of the objects of one store | model, classify |
| `internal/fetch` | Bounded HTTPS client with an operation gate, retries, and a grouped list of what could not be read | nothing |
| `internal/dockerapi` | Read-only Docker client over the Unix socket | sanitize |
| `internal/aws`, `internal/azure`, `internal/gcp`, `internal/kube` | One provider each: sign-in, client, collector, access evaluation, audit events | model, classify, datascan, workload, fetch |
| `internal/collector` | Docker, Trivy (images, machines, code) | model, classify, workload, dockerapi |
| `internal/rules` | Load and check YAML rules, evaluate conditions | model |
| `internal/graph` | Graph, links between sources, all rule evaluation, storage | model, rules |
| `internal/compliance` | Framework catalogues and reports | model, rules |
| `internal/activity` | Cloud audit events against event rules | model, rules, sanitize |
| `internal/admission` | Kubernetes admission webhook | model, rules, graph, kube, workload, sanitize |
| `internal/sensor` | eBPF programs, event reader, container lookup, enrichment, alerting, process kill | model, sanitize, rules, dockerapi |
| `internal/hub` | Users, sessions, tokens, ingest checks, and the client that pushes | model, graph, sanitize |
| `internal/notify` | Terminal, JSON, SARIF, CSV and webhook output | model, sanitize |
| `internal/server` | REST API and dashboard | model, graph, compliance, hub, rules, sanitize, web |
| `web` | The dashboard file, embedded | nothing |
| `cmd/kestrel` | Wiring and flags | all of the above |

`internal/sensor` and `internal/activity` must not import `internal/graph`: they
declare the small interface they need and `cmd/kestrel` passes the store in.
Provider packages do not import each other. There are no cloud SDKs.

A test in `cmd/kestrel` reads the imports of every package and fails when one is
not in this table.

Modules from outside: `go.yaml.in/yaml/v3` (rules, compliance, kube, admission),
`github.com/cilium/ebpf` (sensor), `modernc.org/sqlite` (graph) and
`golang.org/x/term` (cmd, to read a password without echo).

## Sources, scans and workspaces

```go
// Source is one thing that is scanned with one credential.
type Source struct {
	Kind  string // docker, host, kubernetes, aws, azure, gcp, code, image
	ID    string // account number, subscription id, project id, cluster id, host id, repository
	Label string
}
func (s Source) Key() string // "aws:123456789012"

// Scan is what one collector saw in one source.
type Scan struct {
	Source   Source
	TakenAt  time.Time
	Complete bool
	Warnings []string
	Nodes    []Node
	Edges    []Edge
}
```

```go
type Collector interface {
	Scan(ctx context.Context) (*Scan, error)
}
```

What a collector could not read is a warning in its scan; an error means there is
no scan. `Complete` is false when there is any warning.

A collector may name a resource it did not read, such as the bucket in a role's
policy. Such a node has `stub: true`. A stub never overrides a real node, a real
node replaces it, and it is not judged by static or posture rules. A node whose id
belongs to another **kind** of source is made a stub when scans are merged, so a
Docker host can not describe an AWS bucket. Two sources of one kind are not kept
apart this way: two AWS accounts can describe the same resource id. Sources that do
not trust each other belong in different workspaces. Ids of the internet, CVEs, data
classes, repositories, images, host paths and secrets are shared by all sources.

The newest scan of each source is merged with the newest of every other
source **in the same workspace**, and only then do rules run. A workspace is a
customer or a team; nothing is ever merged across workspaces. Without a hub
there is one, called `default`.

A source not scanned for 7 days is still used, with a warning that names its age.

## Graph identifiers

| Node | ID |
|---|---|
| Network | `internet` |
| CVE | `cve:<advisory id>` |
| Image | `image:sha256:<manifest digest>`; `image:id:sha256:<image id>` for one with no digest; `image:ref:<reference>` for one known by its tag only, which is never scanned |
| Data class | `data:<class>` |
| Repository | `repo:<host/owner/name>` |
| Docker container | `container:<full 64-hex id>` |
| Host path | `hostpath:<host id>:<cleaned absolute path>` |
| Secret in a variable | `secret:<resource>:<VARIABLE>`; for Docker the resource is the short container id |
| Everything else | `<type in lower case>:<kind>:<native id>` |

`model.ResourceID(type, kind, native)` builds the last form. The native id is the
ARN in AWS, the lower-cased resource id in Azure, the full resource name in Google
Cloud (`//storage.googleapis.com/projects/_/buckets/x`), and
`<cluster id>/<namespace>/<kind>/<name>` in Kubernetes.

The network, CVE, image, data class, repository, host path and secret forms are
shared: any source may add them. A resource id belongs to the source kind in it.
When scans are merged, a node or edge from a source of another kind can not change
the properties of a node it does not own.

### Node types

`INTERNET`, `ACCOUNT` (account, subscription, project), `NETWORK`, `FIREWALL`,
`LOAD_BALANCER` (also gateways and ingresses), `MACHINE` (cloud machine, host,
cluster node), `CONTAINER` (Docker), `WORKLOAD` (Kubernetes, and managed container
services), `FUNCTION` (also app services), `CLUSTER`, `NAMESPACE`, `IMAGE`,
`REGISTRY`, `IDENTITY` (user, role, group, service account, managed identity),
`ACCESS_KEY`, `BUCKET`, `DATABASE`, `DISK`, `SNAPSHOT`, `SECRET_STORE`, `KEY`,
`QUEUE`, `AI_SERVICE`, `CVE`, `SECRET`, `HOST_PATH`, `DATA_CLASS`, `REPOSITORY`,
`CODE_ISSUE`.

### Edge types

| Edge | Meaning | An attacker moves along it |
|---|---|---|
| `EXPOSES` | reachable from outside; `ports`, `scope` (`internet` or `network`) | yes |
| `ROUTES_TO` | a load balancer or gateway sends traffic on | yes |
| `RUNS_AS` | a machine, workload or function holds this identity | yes |
| `CAN_ASSUME` | an identity can become another | yes |
| `CAN_READ`, `CAN_WRITE` | an identity can read or change what is stored | yes |
| `CONTROLS` | an identity can administer an account or cluster | yes |
| `RUNS_ON` | a container or workload runs on a machine | no |
| `CAN_ESCAPE` | a container's settings let it take over its machine | yes |
| `CONTAINS` | account, cluster or namespace holds a resource | no |
| `USES_IMAGE`, `BUILT_FROM` | runs an image; image comes from a repository | no |
| `HOLDS_DATA` | a store holds data of a class; `count`, `objects`, and `example`, the name of one object | yes |
| `HAS_CVE`, `HAS_SECRET`, `MOUNTS`, `HAS_ISSUE` | weakness or evidence | no |
| `HAS_KEY` | an identity has an access key | no |
| `OPENS_SECRET` | a secret found in a variable or a file is for this identity | yes |
| `USES_KEY` | encrypted with this key | no |

An edge may carry `conditional: true` with a `condition` text: it holds only if a
policy condition that Kestrel can not judge is met. A finding whose path has such
an edge says so and has `conditional` set.

## Properties

`internal/model/registry.go` lists every property with its kind (`bool`,
`string`, `number`, `list`, `time`). No package spells a property name as a string
literal, rules are checked against the registry when they load, and the store and
the hub refuse a node whose property is not registered or has the wrong kind.

**Absent means unknown.** A collector sets a property only when the provider
answered. "Not configured" is an answer (`encrypted: false`); "denied", "failed"
and "this API is not enabled" are not. Every property left out because of a
failure has a warning.

Common properties, set by every collector where they apply:

| Property | Meaning |
|---|---|
| `provider`, `account`, `region`, `native_type`, `tags` | where it is and what the provider calls it |
| `internet_exposed`, `exposure_reason`, `open_ports` | reachable from any address on the internet; ports as `tcp/443`, `tcp/8000-9000`, `all` |
| `public` | the data or the endpoint is open to anyone without signing in |
| `encrypted`, `customer_key` | encrypted at rest, and with a key the customer controls |
| `tls_required`, `min_tls` | |
| `logging`, `versioned`, `backup`, `deletion_protection` | |
| `created_at`, `last_used_at` | RFC 3339 |
| `admin`, `escalates` | an identity has full control; or can give itself that |
| `mfa`, `console_access`, `external` | for identities |
| `instance_id` | joins a machine seen by two sources: `aws:i-…`, `azure:<resource id>`, `gcp:<project>/<zone>/<name>` |
| `scan_target`, `scan_target_at` | what Trivy can read a machine's disk from, `ebs:snap-…` or `ami:ami-…`, and when that copy was made |
| `container_ids` | the containers of a workload that run now; joins a kernel event to it |
| `endpoint` | joins a cluster seen by two sources: the API host in lower case |
| `federated_subjects`, `oidc_subjects` | join a Kubernetes service account and a cloud identity |

## Links between sources

Linking (`internal/graph/link.go`) runs after the merge. It joins nodes, adds edges
and settles whether a published port is reached from the internet. Rules then read
the merged graph, and each link has its own test.

| Link | How |
|---|---|
| Machine | nodes with the same `instance_id` become one, keeping the cloud's id |
| Cluster | nodes with the same `endpoint` become one, keeping the cloud's id. A cluster reached at a loopback address has no `endpoint`, or two local clusters would become one |
| Service account to cloud identity | `CAN_ASSUME` when a subject in `oidc_subjects` matches a pattern in `federated_subjects` **and** the account names that identity where the provider needs it to (`cloud_identity`) |
| Workload vulnerabilities | copied from its image when the workload has no scan of its own |
| Container on a cloud machine | a container or workload is not internet-exposed when its machines are known not to be, or its port is not in their `open_ports`; the edge from the internet is removed and `exposure_reason` says why. When a machine does let the port through, the edge gets `scope: internet`. When nothing is known about the machine it keeps `scope: network` |
| Behind a load balancer | a container or workload that a load balancer open to the internet sends traffic to, directly or through other load balancers, gets `internet_exposed: true` and the name of the balancer in `exposure_reason`. It is never set to false this way |
| Escape | `CAN_ESCAPE` from a privileged container, or one with a writable sensitive mount or a runtime socket, to the machine it runs on |
| Leaked key | an access key id found in a variable, a file or code gets `OPENS_SECRET` to the identity that owns it. Only the id is compared, never the secret part |
| Image to code | `BUILT_FROM` from the image's `org.opencontainers.image.source` label |

A subject is `<issuer> <subject>`. The issuer is the OIDC issuer without
`https://`; `<project>.svc.id.goog` for Google; `endpoint:<API host>` for EKS Pod
Identity. The subject is `system:serviceaccount:<namespace>:<name>`, and a pattern
may use `*` and `?`.

A published port is `address:port->port/protocol`, where both sides may be ranges of
the same length (`0.0.0.0:5000-5010->5000-5010/udp`), or `protocol/port` for a node
port. A range is let in when the machine's `open_ports` reach any part of it.

A small scan can ask for a great many links: a thousand workloads of one image with a
thousand vulnerabilities are a million. Published ports, vulnerabilities, service
accounts and keys each have their own budget of 1,000,000 edges and 20,000,000
comparisons, so that one does not starve another. What a budget leaves out is reported
as a warning of the evaluation, which then is not complete. Vulnerabilities are linked
for the workloads with the fewest first, and a workload gets all of them or its
`cve_scan` stays unknown.

## Fetching

`internal/fetch` is the only way to a cloud or cluster API.

```go
type Gate func(op string, r *http.Request) error

type Client struct { /* gate, http client, limits */ }
func New(o Options) *Client
func (c *Client) Do(ctx context.Context, op string, r *http.Request, sign func(*http.Request) error) ([]byte, http.Header, error)
```

- The gate runs before signing. An operation that is not on the provider's list
  is refused and nothing leaves the machine.
- HTTPS only, verified. Plain HTTP only to the metadata addresses
  (`169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::254`,
  `fd00:ec2::23`, `metadata.google.internal`) and to loopback when a test endpoint is set.
- No redirects. Page links must stay on the same host.
- 64 MiB a response, 60 seconds a request, 4 tries on 429 and 5xx with growing,
  random waits that honour `Retry-After` up to 30 seconds.
- An error holds the status and the provider's error code and a message of at most
  300 characters. It never holds a header, a query string or a request body.
- Page loops stop at 10,000 pages and at a repeated page token. Both are warnings.

`fetch.Gaps` collects failures. It groups them, so that a missing permission is
one line and not two hundred: `aws: s3:GetBucketPolicy was denied for 14 buckets
(assets, logs, …)`.

Each provider keeps its allowlist in `ops.go`: operation, the permission it needs,
and what for. `kestrel permissions <provider>` prints the smallest read-only role
from the same table, so the documentation can not differ from the code. A test
fails when a listed operation is not a read.

## Sign-in

Credentials are looked up in this order, and the output says which was used,
never its value.

| Provider | Order |
|---|---|
| AWS | `--profile` through `aws configure export-credentials`; environment; web identity token; container endpoint; instance metadata (IMDSv2 only); then the AWS CLI. A profile named in `AWS_PROFILE` comes after the web identity token |
| Azure | environment (secret or federated token); managed identity when `--managed-identity` is given; then `az account get-access-token` |
| Google Cloud | `GOOGLE_APPLICATION_CREDENTIALS` (service account, authorised user, external account with a file source); application default file; metadata; then `gcloud auth print-access-token` |
| Kubernetes | `--kubeconfig`, `KUBECONFIG`, in-cluster, `~/.kube/config`; client certificate, token, token file, exec plugin |

`--assume-role ARN` (AWS) takes on a role first, for a scan of many accounts.
Scanning needs the source to be named on the command line. `kestrel scan` alone
stays a scan of the local Docker: Kestrel never picks up a cloud login by itself.

## Access evaluation

Each provider has a pure evaluator: policies in, `CAN_ASSUME`, `CAN_READ`,
`CAN_WRITE`, `CONTROLS` edges and `admin` and `escalates` out.

- **AWS**: identity policies (inline, attached, through groups), permission
  boundaries, bucket, key and secret policies, trust policies. Explicit deny wins.
  `NotAction`, `NotResource` and wildcards are evaluated. A condition that is not
  understood makes an allow conditional and is ignored for a deny, with the edge
  marked. Between accounts both sides must allow.
- **Azure**: role assignments at management group, subscription, resource group
  and resource, inherited downwards; role definitions with `notActions`; data
  actions decide `CAN_READ` and `CAN_WRITE`. Classic key access is judged by
  whether the identity can list the account's keys.
- **Google Cloud**: bindings at organisation, folder, project and resource;
  permissions from the role's definition; conditions make the edge conditional;
  `iam.serviceAccounts.actAs`, `getAccessToken` and key creation become
  `CAN_ASSUME`.
- **Kubernetes**: roles, cluster roles and bindings with aggregated rules.
  `escalates` for `bind`, `escalate`, `impersonate`, creating pods in a namespace
  with a stronger service account, reading secrets, and `nodes/proxy`.

`CAN_READ` edges are written per identity and store, only for identities that a
machine, workload, function, person or outside account can hold. When one
identity can read more than 200 stores of a type, and that is all of them, it gets
one edge to the account instead, with `all_of` naming the type, and path rules
treat that as an edge to each. Edges of one kind to an account are told apart by
`all_of`, so there is one for each type.

## Rules

Built-in rules are YAML files in `internal/rules/builtin/`, one per subject. A
user's file has the same form. By default it replaces the built-in rules; with
`extends: builtin` it adds to them, may turn rules off with `disable: [ID, …]`,
and may list `exceptions`.

Unknown fields, duplicate ids, unknown severities, node types, edge types and
properties, a comparison that does not fit the property's kind, and a rule with
nothing to check are load errors.

### Conditions

```yaml
where:
  - {property: encrypted, is: false}
  - {property: min_tls, below: 1.2}
  - {property: open_ports, reaches: [22, 3389], protocol: tcp}
  - {property: created_at, older_than_days: 90}
  - {property: engine, in: [mysql, postgres]}
  - {any: [{property: a, is: true}, {property: b, is: true}]}
```

Operators: `is`, `not`, `in`, `matches` (patterns with `*` and `?`), `at_least`,
`below`, `contains`, `reaches`, `older_than_days`, `known`, `any`. All entries must hold. Each entry is **yes**, **no** or
**unknown**, and unknown is what an absent property gives. "And" is no if any part
is no, otherwise unknown if any part is unknown. "Or" is the mirror image.
`protocol` (`tcp` or `udp`) goes only with `reaches`. It leaves out ports open
over the other protocol; a port with no protocol recorded still counts.
`{property: x, known: false}` is the only way to ask for absence, and is refused
in a posture rule.

### Posture rules

```yaml
posture_rules:
  - id: AWS-S3-001
    severity: HIGH
    category: storage
    title: "Bucket is open to anyone"
    resource: BUCKET
    provider: aws          # optional
    applies: []            # optional conditions: no or unknown means not judged
    where:                 # what is wrong
      - {property: public, is: true}
    fix: "Turn on Block Public Access for the bucket."
    controls: {cis-aws: ["2.1.4"], pci-dss: ["1.4.4"]}
```

Every resource of the type gives one result: **fail** (all of `where` holds),
**pass** or **unknown**. Unknown results are one warning per rule with the number
of resources and at most five names, and make the evaluation incomplete.
`applies` that is unknown gives unknown.

### Path rules

```yaml
path_rules:
  - id: PATH-001
    severity: CRITICAL
    title: "Vulnerable machine on the internet can read sensitive data"
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES, ROUTES_TO], node: [MACHINE, WORKLOAD, FUNCTION], hops: 3}
      - {has: {edge: HAS_CVE, where: [{property: severity, at_least: CRITICAL}]}}
      - {edge: [RUNS_AS, CAN_ASSUME, CAN_ESCAPE], node: [IDENTITY], hops: 5}
      - {edge: [CAN_READ, HOLDS_DATA], node: [DATA_CLASS], hops: 2}
    fix: "…"
```

A step moves along up to `hops` edges (default 1) of the given types to a node of
the given types for which `where` holds. `has` does not move: it asks for a
weakness on the node reached and adds it to the evidence. Whether a node has a CVE
or holds data is unknown until a scan of that kind has succeeded for it.

Matching is breadth first. There is one finding for each rule and **subject**: the
first node after the internet, the first node of a path that does not start there,
or the step marked `subject: true`. After the subject the search does not come back
to it or to the internet, except that an account may also be where the path ends:
a value kept on an account, as in project metadata, can open that same account.
Three passes are made: with certain edges only, then with
edges whose policy condition has to be met (the finding is `conditional`), then
with unknown properties, which gives a warning and no finding.

`all_of` on an edge to an account stands for every node of that type whose
`account` equals the account's own. Every resource therefore sets `account`.

Limits: 12 edges in a path, 2,000 findings of one rule, 5,000,000 steps in one
evaluation. Reaching one is a warning and makes the evaluation incomplete.

For the path findings together Kestrel also works out the **cuts**: up to five edges
whose removal ends the largest number of findings. Each is found by taking the edge
out and running the rules again.

### Static rules

`static_rules` keep their old form. They apply to `CONTAINER` and `WORKLOAD`.

### Runtime rules

`match_binaries` as before, and two new forms:

```yaml
runtime_rules:
  - {id: RT-010, …, event: file, match_paths: ["/etc/shadow", "/root/.ssh/*"]}
  - {id: RT-020, …, event: connect, match_ports: [3333], match_addresses: ["169.254.169.254/32"], not_binaries: [aws]}
```

### Activity rules

```yaml
activity_rules:
  - id: CLOUD-001
    severity: HIGH
    title: "Audit log turned off"
    provider: aws
    actions: ["cloudtrail.amazonaws.com:StopLogging", "cloudtrail.amazonaws.com:DeleteTrail"]
    where: [{field: succeeded, is: true}]
```

Fields: `actor`, `actor_kind`, `source_address`, `user_agent`, `succeeded`, `mfa`,
`root`, `target`, `anonymous`, `region`.

### Exceptions

```yaml
exceptions:
  - {rule: AWS-S3-001, resource: "bucket:aws:arn:aws:s3:::public-site", reason: "website", until: 2027-06-30}
```

`resource` may use `*`. A reason is required. An accepted finding is not dropped:
it is listed as accepted, does not count for the exit code, and returns when
`until` has passed. An exception that matches nothing is a warning.

## Findings

`Finding` keeps its fields and gains `category`, `resource`, `resource_label`,
`resource_type`, `source`, `fix`, `controls`, `conditional`, `accepted`,
`first_seen` and `evidence`. Ids:

| Kind | ID |
|---|---|
| Static rule | `<rule>:<first 12 of the container id>`, or of the hash for a workload |
| Posture rule | `<rule>:<first 12 hex of SHA-256 of the resource id>` |
| Path rule | `<rule>:<first 12 hex of SHA-256 of the subject's id>` |

An id is the same from scan to scan, so `first_seen` carries over and a finding
that went away is reported as resolved.

## Storage

SQLite through `modernc.org/sqlite`, file mode `0600`, WAL,
`PRAGMA user_version = 3`. Files must be regular and owned by the user; see
`internal/graph/store.go`. Open a database once per process.

| Table | Holds |
|---|---|
| `scans` | workspace, source kind, id and label, time, complete, warnings |
| `nodes`, `edges` | rows of one scan |
| `evaluations` | workspace, time, complete, warnings, checks |
| `findings` | rows of one evaluation |
| `first_seen` | workspace, finding id, time |
| `alerts` | workspace, source, time, alert; at most 100,000 of each workspace |
| `users`, `sessions`, `tokens` | hub only; passwords and tokens as hashes |
| `cursors` | how far each audit log has been read |

The newest 5 scans of each source and 20 evaluations of each workspace are kept.
A version 1 database is changed in one transaction: each old snapshot becomes a
scan of a Docker source, its findings an evaluation, its alerts move over.
A newer version is refused.

`kestrel forget KIND:ID` drops the scans of one source and judges the rest again. An
evaluation with no scans at all is not complete: nothing has been scanned.

```go
func (s *Store) SaveScan(ctx context.Context, workspace string, scan *model.Scan) error
func (s *Store) LatestScans(ctx context.Context, workspace string) ([]model.Scan, error)
func (s *Store) SaveEvaluation(ctx context.Context, workspace string, e *Evaluation) error
func (s *Store) LatestEvaluation(ctx context.Context, workspace string) (*Evaluation, error)
```

## Collectors

### Docker

- **Only running containers** are listed.
- **Exposed**: any published port bound to an address that is not loopback (an
  empty address means all addresses). A container with host networking is exposed,
  with the reason recorded.
- **Root**: the configured user is empty, `root`, or UID `0`, with or without a
  group part.
- **Privileged**: the privileged flag, or added capability `ALL` or `SYS_ADMIN`.
- **Sensitive mount**: a bind mount whose source is `/`, is one of `/etc`,
  `/proc`, `/sys`, `/root`, `/boot`, `/dev`, `/run`, `/var/run`, `/var/lib/docker`,
  `/var/lib/kubelet`, is inside one of those, or contains one of them (`/var`). Any
  source whose file name is `docker.sock`, `containerd.sock`, `crio.sock` or
  `podman.sock` is sensitive. Read-only mounts of `/etc/localtime`,
  `/etc/timezone` and `/etc/resolv.conf` are not.
- **Secret**: the value has a well-known format, or the variable name looks like a
  credential and the value is not a setting; see `internal/classify`.
- **Volumes**: a local volume that bind-mounts a host directory is judged like a
  bind mount. Volumes of other drivers are not looked into.
- **Swarm**: a service's published ports do not show on its containers, so the scan
  warns that their exposure is unknown.
- **Machine**: the host is a `MACHINE` node, with `RUNS_ON` from each container.
  Its id is a hash of `/etc/machine-id`, or Docker's own id where there is none.

### Trivy

- Runs with a fixed list of arguments, in a new empty directory, without the
  `TRIVY_` variables that filter a report. Output limit 64 MiB, 30 minutes a target.
- Images: `trivy image … -- <reference>`, where the reference is
  `sha256:[0-9a-f]{64}` for Docker and `name@sha256:[0-9a-f]{64}` for a registry.
- Machines: `trivy rootfs … -- <root>` with the vulnerability scanner only.
- Disks: `trivy vm … -- ebs:<snapshot>` or `ami:<image>`, only with
  `--scan-snapshots` and only for snapshots and images that already exist.
- Code: `trivy fs --scanners vuln,misconfig,secret … -- <dir>`. The text of a
  secret Trivy found is dropped while parsing and is in no type.
- A target whose operating system was not recognised, not supported or past end of
  life makes the scan incomplete. A missing Trivy is a warning, not an error.
- An image known only by a tag is not scanned, because the tag may since name
  another image. `TRIVY_` registry logins are passed on only for the host given
  with `--registry`.

### Kubernetes

Pods are grouped by their owner into one `WORKLOAD`. Judged per workload: root,
privileged, capabilities, host namespaces, host paths, secret-looking variables,
service account and whether its token is mounted, resource limits, probes, image
tags. Exposure comes from Services of type LoadBalancer and NodePort, Ingresses and
Gateway routes. A Service with an internal load balancer annotation is not
exposed. Network policies give `network_policy` per workload. Secrets and config
maps are not read unless `--secret-names` is given, because a role that may list
secrets may also read them. With it they are asked for as
`PartialObjectMetadataList`, which leaves out the values; an answer in another form
is refused. Annotations are dropped while parsing, because `kubectl apply` leaves a
copy of the values in one of them.

### AWS, Azure, Google Cloud

See `docs/coverage.md`. All enabled regions are scanned unless `--region` is given.
A region or an API that is not enabled is not a gap; one that is denied is.

### Data classification

Only with `--sample-data`. For each object store, at most 50 objects, spread over
the listing, with a text-like name or type and at most 5 GiB, and of each the first
256 KiB with a ranged read. Compressed objects are skipped and counted. Classes:
payment cards (with checksum and issuer range), US social security numbers, IBAN
(with checksum), email addresses, phone numbers, private keys, cloud keys and
other known secret formats, health record codes. A class needs a minimum number of
distinct hits. Kept: class, number of objects and hits, and the name of one object.
A sample is held in memory and cleared after use.

## Sensor

- Programs on `sched_process_exec`, `sys_enter_connect` and `sys_enter_openat`
  and `sys_enter_openat2`. The last three start only when a rule needs them.
- Needs Linux 5.8 or newer with BTF, cgroup v2, and root or `CAP_BPF` and
  `CAP_PERFMON`. When one is missing, `watch` says which and stops.
- On x86-64 the older `open` call is hooked as well. Connecting to a Unix socket is
  judged by the file rules, so that a rule can name the Docker socket.
- Every event has a kind, pid, ppid, uid, cgroup id and `comm[16]`, then
  `filename[256]`, or an address family, address and port. One 1 MiB ring buffer.
  Events that do not fit are counted and reported.
- File events are filtered in the kernel by the first 16 bytes of each rule's
  path, so that a busy container does not fill the buffer. A rule with `*` in the
  place of a directory (`/home/*/.ssh/id_rsa`) is filtered by the part before the
  star and by the file's name; one that begins with `*` is refused. Relative paths,
  and paths with `..`, are passed on and judged in user space.
- Built with `bpf2go`; the compiled object is committed. `make generate` rebuilds
  it in a container.
- Container lookup: the cgroup id is the inode of the container's cgroup directory.
  Kestrel walks the cgroup tree for directory names holding a 64-hex id, and walks
  again when it sees an unknown id. `/proc/<pid>/cgroup` is a fallback only in the
  initial PID namespace. Names come from Docker, or in a cluster from the
  Kubernetes scan.
- The same rule, container and file within 10 seconds is one alert. One rule raises
  at most 20 alerts a minute from one container. The rest are counted and logged.
- What a container's healthcheck runs is alerted the first time; later starts on
  the healthcheck's schedule are counted instead.

**Killing a process** needs `--kill RULE_ID` for each rule. It acts only on a
process in an identified container that is not Kestrel's own and not PID 1 of the
host. It opens a pidfd, reads the cgroup and start time again through `/proc`,
compares them with the event, and only then sends `SIGKILL` to the pidfd. The alert
says `killed`, `gone` or why not. A kill comes after the program has started, so it
limits damage and does not prevent it.

### Blast radius tags

`INTERNET_EXPOSED`, `ROOT`, `PRIVILEGED`, `SENSITIVE_MOUNT`, `SECRETS_IN_ENV`,
`<n>_CRITICAL_CVES`, `CVES_UNKNOWN`, `NOT_IN_LAST_SCAN`, and from the merged graph
`CAN_REACH_DATA`, `CAN_ADMIN_ACCOUNT`, `CAN_ESCAPE_TO_HOST`.

## Cloud activity

`kestrel watch aws|azure|gcp` reads the audit log from its cursor, every five
minutes (`--every`) or once with `--once`, with thirty minutes of overlap and events
deduplicated by id. The first run looks back one hour. `kestrel watch kubernetes
--audit-log FILE` reads an audit file from its start, however old its entries are,
and then follows it, through rotation too; files that were rotated away before it
started are not read. It needs no login to the cluster. Events become one form:

```go
type ActivityEvent struct {
	ID, Provider, Account, Region, Action, Actor, ActorKind string
	SourceAddress, UserAgent, Target                         string
	Time                                                     time.Time
	Succeeded, MFA, Root, Anonymous                          *bool
}
```

Request and response bodies are not kept. The alert has the actor's blast radius
when the actor is in the graph.

## Compliance

`internal/compliance/frameworks/*.yaml` lists every control of a framework with its
id and a short description in our own words, never the framework's text. Rules
name the controls they help to judge. A control is:

- **fail** when a mapped rule failed on a resource without an exception;
- **unknown** when none failed and one could not be judged;
- **pass** when all mapped rules judged at least one resource and passed, where a
  resource with an exception counts as judged but keeps the control from failing;
- **no resources** when there was nothing to judge;
- **not covered** when no rule is mapped.

A report always starts with how many of the framework's controls Kestrel covers. A
control marked `partial` in the catalogue shows "pass (partly checked)", and so
does one where some of the mapped rules had nothing to look at. A mapped rule that
was not in the evaluation makes the control unknown.

## Hub

`kestrel serve --hub` turns on login and ingest.

| Route | Method | Who |
|---|---|---|
| `/api/login` | POST | anyone, 5 failures a minute per address and per user |
| `/api/logout` | POST | a session, with its CSRF token |
| `/api/ingest/scan`, `/api/ingest/alerts` | POST | a token |
| everything else | GET, HEAD | a session with a role in the workspace |

- Passwords: PBKDF2-HMAC-SHA-256, 600,000 rounds, 16-byte salt, at least 12
  characters, set on the command line of the hub and read without echo. An unknown
  user costs the same time as a wrong password.
- Sessions: 32 random bytes, stored as SHA-256; cookie `HttpOnly`, `SameSite=Strict`,
  `Secure`, 12 hours, ended by a password change.
- Tokens: `kst_` and 32 random bytes, stored as SHA-256, bound to one workspace and
  one source key, optional expiry. A token can write only its source.
- Roles: `viewer` reads the workspaces named for it; `admin` reads all. Users and
  tokens are managed only on the hub's own command line.
- Ingest: 64 MiB compressed, 512 MiB opened, 500,000 nodes, 2,000,000 edges, types
  and properties checked against the registry, text at most 4 KiB, ids must belong
  to the token's source kind. A time more than two minutes ahead is refused. A push
  of alerts holds at most 8 MiB and 1,000 alerts, and a token 2,000 a minute.
- TLS: `--tls-cert` and `--tls-key`, or `--behind-tls-proxy`. Without either the hub
  starts only on loopback.
- The hub evaluates. A host's own findings are not taken from it.

`--hub URL` with `KESTREL_HUB_TOKEN` or `--hub-token-file` makes `scan` and `watch`
push. A push that fails exits 2, and the local database still has the scan.

## Admission

`kestrel admission` answers `AdmissionReview` v1 over TLS. It judges the pod
template with the same workload facts and the posture rules marked `admission: true`.
`--mode warn` (default) allows with warnings; `--mode deny` refuses `HIGH` and
above. An object it can not read is allowed with a warning in `warn` and refused in
`deny`. An update is refused only for what it makes worse. `kestrel admission
--manifest --image IMAGE` prints the objects to install, with `failurePolicy:
Ignore` and `kube-system` and its own namespace left out. The manifest holds the
private key of the webhook's certificate, which lasts one year.

## Output

- Terminal: what was scanned, warnings, then findings grouped by severity with path
  and fix. Every untrusted string goes through `internal/sanitize`.
- JSON: `{"schema_version":1,"complete":…,"warnings":[],"findings":[]}`; new fields
  are added, none is removed. SARIF 2.1.0. CSV for findings and reports, with cells
  that begin with `=`, `+`, `-`, `@`, tab or carriage return quoted.
- Webhook: as before; HTTPS except to loopback, no redirects, errors name the host
  only.

## Commands

| Command | What it does |
|---|---|
| `kestrel scan [docker]` | this machine's containers |
| `kestrel scan host [--root DIR]` | packages of this machine |
| `kestrel scan kubernetes\|aws\|azure\|gcp` | a cluster or a cloud |
| `kestrel scan code DIR`, `kestrel scan image REF` | a repository or an image |
| `kestrel findings` | the newest evaluation again, with filters |
| `kestrel report --framework NAME` | a compliance report; `--list` names the frameworks |
| `kestrel forget KIND:ID` | drop the scans of one source |
| `kestrel watch` | kernel events (Linux, root) |
| `kestrel watch aws\|azure\|gcp\|kubernetes` | audit events |
| `kestrel serve [--hub]` | the dashboard |
| `kestrel user`, `kestrel token` | hub accounts |
| `kestrel admission`, `kestrel admission --manifest` | the webhook, and what installs it |
| `kestrel permissions PROVIDER` | the smallest read-only role |
| `kestrel rules [--check FILE]` | list or check rules |

A scan prints the findings that touch what it scanned and one line about the rest.
Exit codes of `scan`: 0 complete and nothing found, 1 findings, 2 error, 3
incomplete and nothing found. `--fail-on SEVERITY` sets what counts as found
(default LOW). `findings` uses the same codes; `report` exits 0 when it was written;
`watch --once` exits 1 when it raised an alert and 3 when it could not read
everything. When several accounts are scanned and one fails, the others are still
saved and shown, and the command exits 2.

`--all-subscriptions` (Azure) and `--all-projects` (Google Cloud) scan every one the
login can see. `findings`, `report` and `forget` take `--workspace` for a hub's
database. `--registry HOST` says which registry the `TRIVY_` logins are for.

`--db` defaults to `./kestrel.db`. Secrets are taken from the environment or a file,
never from a flag's value.

## Dashboard and API

One page with no outside requests. It builds the DOM with `textContent` and SVG
elements, never `innerHTML`. Views: overview, attack paths, findings, inventory,
identities, compliance, activity, sources. Responses carry a strict content
security policy, `nosniff`, `no-store` and `frame-ancestors 'none'`, and have hidden
and reordering characters replaced. The Host header must name loopback or an
`--allow-host` value.

`GET /api/overview`, `/api/findings`, `/api/finding?id=`, `/api/graph?finding=`,
`/api/resources`, `/api/resource?id=`, `/api/identities`, `/api/compliance?framework=`,
`/api/alerts`, `/api/sources`, `/api/workspaces`, `/api/me`. Lists take `limit`
(at most 1,000) and `offset` and return `total`.

## Invariants, each held by a test

1. A secret value never appears in a node, edge, finding, database, log or output.
2. A scan or an evaluation that could not judge something is not reported as
   complete.
3. No untrusted string reaches a terminal with control characters.
4. The Docker client sends only `GET`.
5. A webhook URL's path and query never appear in an error or log.
6. The dashboard refuses a foreign Host header, and any write method except login,
   logout and ingest on a hub.
7. A rules file with a mistake fails to load.
8. An image reference, a snapshot id or a directory name can not become a Trivy
   option.
9. No request that is not on a provider's read list is signed or sent.
10. A cloud credential goes only to that provider's hosts, and appears in no error,
    log, database or push.
11. Kubernetes secret values and cloud secret values are never requested.
12. Nothing sampled from an object store leaves the classifier.
13. An absent property never counts as a pass.
14. Data of one workspace is never merged with, or shown to, another.
15. A token can change only its own source.
16. A process is killed only when its rule was named, it is in a container, and it is
    still the process of the event.
17. Running `kestrel scan` without a source uses no cloud or cluster credential.

## Tests

- Offline. Provider tests use a local server with recorded or documented answers,
  and an empty home directory, so no login of the machine running them is found.
- Each invariant has a test that was seen to fail with the protection taken out.
- Evaluators have tables of cases with the expected answer.
- `lab/` runs the parts that can be run for real: Docker and the sensor in
  Docker-in-Docker, Kubernetes in k3s, and AWS against an emulator. What was only
  tested against documented answers is listed in the README.

## Done means

| Part | Accepted when |
|---|---|
| Docker and sensor | the lab still flags `vuln-web` and `escape-risk`, nothing for `safe-app`, and raises alerts for a shell, a connection to the metadata address and a read of `/etc/shadow` |
| Kubernetes | the k3s lab finds an exposed privileged workload and its path to the node, and nothing on the safe one |
| AWS | the emulator lab finds a public bucket and a path from an exposed machine through its role to a bucket |
| Azure, Google Cloud | the same two findings from documented answers |
| Links | a pod with a cloud role reaches a bucket across two scans |
| Compliance | a report names covered, failed, unknown and not covered controls, and its totals add up |
| Hub | two sources in two workspaces; a viewer of one can not see the other by any route |
| Release files | `make dist` builds the archives, and the README quick start works from a clean clone |
