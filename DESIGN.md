# Kestrel design

## The problem

"We have a cloud account or two, a Kubernetes cluster, some virtual machines and
a few Docker hosts. Every tool gives us its own list. One says a bucket is not
versioned, one says there are four hundred CVEs, one says a role is too broad.
Nobody can tell us which of these lets someone from the internet reach our
customer data. And if someone did get in, we would not know."

Kestrel answers four questions, over everything it is pointed at:

1. What do we run, and what of it can be reached from outside?
2. Which **combinations** of weaknesses give an attacker a path to something that
   matters, and which single fix breaks the path?
3. Which settings break good practice, and how do we stand against a compliance
   framework?
4. What is happening right now, on hosts and in the cloud control plane, and how
   bad is it given what that machine or identity can reach?

## Who it is for

The one or two people who look after security at a company of 50 to 500, or the
managed-service provider who does it for them. They can create a read-only role.
They will not run a graph database, a message queue and nine services.

## Goals

- **One graph.** Docker hosts, virtual machines, Kubernetes, AWS, Azure, Google
  Cloud, code and images all become nodes and edges in the same graph, so a path
  can start at a Kubernetes service and end in an S3 bucket.
- **Read-only by construction.** Every cloud client holds a list of the read
  operations it may send and refuses anything else before it is signed. Kestrel
  needs no write permission in any account.
- **One static binary.** No server, database or language runtime to install.
  Vulnerability and code checks also need Trivy.
- **Missing data is reported as missing.** A setting that could not be read is
  unknown, not fine. A scan with unknowns is incomplete and says why.
- **Deterministic.** Every finding comes from a rule that can be read in a YAML
  file. No model decides anything.
- **Secrets and personal data never travel.** Names, locations and counts are
  kept. Values are not.
- One host works alone. Many hosts can report to one hub with a login.

## Not goals

- Changing cloud resources. Kestrel says what to fix and shows how; it does not
  fix it. The only actions it can take are killing a process in a container and
  refusing a pod at admission, both off until asked for.
- Replacing a vulnerability or code scanner. Kestrel runs Trivy and adds the
  context Trivy does not have.
- Running as a hosted service.
- Creating disk snapshots to look inside a machine. That needs write access to
  the account.

## Capabilities

| Area | What Kestrel does | Common name |
|---|---|---|
| Inventory | Lists machines, containers, functions, clusters, identities, stores, networks and AI services, and how they connect | asset inventory |
| Attack paths | Finds chains across resources: reachable, weak, with an identity, that reaches data | toxic combinations, security graph |
| Cloud settings | Judges resources against posture rules | CSPM |
| Kubernetes | Judges workloads, access control and network policy; can refuse bad pods | KSPM |
| Identity | Works out what each identity can really do, including by taking on another | CIEM |
| Data | Samples object stores for card numbers, identity numbers, keys and similar, when asked | DSPM |
| Workloads | Packages with known vulnerabilities in images and Linux machines and, when asked, in AWS disk snapshots and machine images that already exist | CWPP, vulnerability management |
| Code | Infrastructure code, dependencies and committed secrets, linked to the image that runs | code security |
| AI | Managed AI services, notebooks and AI keys, judged like any other resource | AI-SPM |
| Runtime | Program starts, connections, opened files and socket use in containers; can kill the process for rules you name | runtime sensor |
| Cloud activity | Reads the cloud audit log and raises alerts on known attacker steps | CDR |
| Compliance | Shows which controls pass, fail or could not be judged, and which Kestrel does not cover | compliance reports |
| Hub | One console for many hosts and accounts, with sign-in; an admin reads every workspace, a viewer the ones named | central console |

## Shape

```
 docker  host  kubernetes  aws  azure  gcp  code  image
    \      \       \        |     |     /     /     /
     └──────┴───────┴── collectors (read-only) ────┘
                            │ nodes, edges, what could not be read
                            ▼
              one snapshot per source (SQLite)
                            │ merged, links between sources resolved
                            ▼
                       one graph ◄── posture, path and static rules
                            │
             findings ──────┼──────► compliance report
                            │
   table / JSON / SARIF / webhook / dashboard / hub

 kernel events ─► sensor ─┐
                          ├─► runtime and cloud rules ─► alerts, with what the
 cloud audit log ─────────┘                              actor can reach
```

The step that matters is the merge. Each source is scanned on its own schedule,
by its own credentials, perhaps on its own machine. Rules run over the latest
snapshot of all of them together. A Kubernetes scan knows that a service account
carries the annotation of an AWS role; an AWS scan knows what that role can
read. Neither can see the path alone.

## Data

A node is a resource, an identity, a weakness or a class of data. An edge is a
fact that lets an attacker move, or that puts a resource in its place. Node types
are the same in every cloud: a rule about a `BUCKET` holds for S3, Blob Storage
and Cloud Storage.

A property that is absent is **unknown**. This is the main rule for collectors.
They set `encrypted: false` only after the provider said so. When permission is
denied they leave it out and record a warning, and the rule engine reports the
check as not judged.

## Identity

Knowing that a role exists is not useful. Kestrel evaluates policies: allow and
deny statements, groups, inherited role assignments, resource policies and trust.
The result is a small set of edges: this identity can assume that one, can
read or write this store, controls this account. The evaluation is conservative
in one direction and says so: conditions it does not understand are treated as
"may be allowed" and marked, so a path is shown with the words "if its conditions
are met" and is never silently dropped.

## Threat model for Kestrel itself

| Threat | Answer |
|---|---|
| Resource names, tags, policies, image contents and file names are written by an attacker | Size limits, no execution, and one sanitizer before any terminal, webhook or web output |
| Kestrel's credentials are stolen and used to change an account | They are the user's own, read-only by our documentation, and are never written to disk, logged or sent to the hub |
| A bug makes Kestrel change something | Clients refuse every operation that is not on their read list, before signing |
| Kestrel reads secrets while inventorying | Only names are kept. Kubernetes secrets are not listed unless asked for, and then asked for as metadata only; annotations, which can hold a copy of the values, are dropped as the answer is read. The Kubernetes right to list secrets also allows reading them, and the printed role says so. Secret managers are listed, never read |
| Data sampling copies personal data | Off by default. Bounded reads, classified in memory; only the class, the count and the object's name are kept |
| A hostile server or a changed endpoint | HTTPS with verified certificates, no redirects to other hosts, bounded bodies and time |
| A cloud credential is sent to the wrong host | Endpoints are built from a fixed list of suffixes, never from data in a response, except the page links that stay on the same host |
| A credential helper named in a kubeconfig runs a program | It runs only what the user's own kubeconfig names, as kubectl does, and Kestrel says so |
| The hub shows a map of every weak point | Login required, TLS required away from localhost, scoped users, no state-changing routes but login, logout and ingest |
| A stolen host token poisons the hub | A token can write only its own source, everything it sends is checked against the known types and limits, and it can read nothing |
| A webhook URL contains a token | Never logged; HTTPS required except to localhost; redirects refused |
| A tampered Trivy binary | The images and lab we ship pin a version and check it against a checksum committed here. A Trivy the user installed is outside that pin |
| A flood of events hides an attack | Dropped events and suppressed alerts are counted and reported |
| Killing the wrong process | Off by default, containers only, and the process is held by a descriptor and checked again before the signal |

## Honest limits

General:

- The AWS, Azure and Google Cloud scans have never been run against a real
  account. They are tested on recorded and emulated responses.
  [docs/coverage.md](docs/coverage.md) says what each part was tried against.
- "Reachable" is worked out from configuration: public address, firewall rules,
  routes, load balancers. Nothing is probed. Web application firewalls, on-premises
  firewalls and access rules inside an application are not seen.
- Policy evaluation covers identity policies, AWS group membership, trust,
  resource policies on stores, and permission boundaries. AWS organisation
  policies, Google Cloud deny and organisation policies are not read, so Kestrel
  can say that something is allowed when one of those forbids it.
- Azure and Google Cloud group members are not known: a right given to a group is
  shown for the group only, and a path from a person through a group is not found.
- An attack path is a possibility and not a proof that it can be exploited.
- Rules cover the services listed in the pages under
  [docs/coverage/](docs/coverage/). Other services are not seen at all.
- The admission webhook starts with `failurePolicy: Ignore`: one that is down or
  too slow lets objects through.
- Judging a large environment takes memory: 2,000 workloads with 2,000
  vulnerabilities each took 12 s and about 630 MB, and 1,000 AWS roles that may
  all assume each other about 28 s and 1.3 GiB, on a laptop with made-up data.

Docker:

- "Exposed" means a port is published beyond localhost, unless the machine is
  also in a scanned cloud account. Containers on host networking are treated as
  exposed. Containers on macvlan or ipvlan networks are not detected as exposed.
- "Root" means the container's configured user is root or unset. A named user
  mapped to UID 0 inside the image is not detected. User namespace remapping is
  not considered.
- Only running containers are scanned.

Runtime:

- The sensor sees program starts, connections and opened files. It does not see
  code that runs inside an already running process.
- Program rules match names. A renamed or copied binary is not matched.
- A file reached through a symbolic link, a hard link, another mount or
  `/proc/<pid>/root` has another name and does not match.
- Files and connections made through `io_uring`, or by 32-bit programs on a
  64-bit kernel, are not seen, and neither is UDP sent without `connect`.
- A kill comes after the program has started or the call has begun. It limits
  damage and does not prevent it.
- An attacker with root on the host can stop Kestrel or alter its database.
- Cloud audit logs arrive minutes late, so cloud alerts do too.

Code and vulnerabilities:

- Scanning Terraform can make Trivy download remote modules from hosts the code
  names. Scan code you do not trust where outgoing traffic is blocked.
- Trivy can skip a file it can not read and still report success. Kestrel reads
  its log to catch this; the lines it looks for are those of Trivy 0.77.0.

Data and secrets:

- Secret detection is by variable name and well-known value formats. It will miss
  some and flag some that are harmless.
- Data classification samples the first part of a limited number of text objects.
  Finding nothing in a sample does not show that a bucket holds nothing.

Trivy runs with the same rights as Kestrel, including access to the Docker
socket. Install it from its official release, verify it, and use 0.77.0, the
version Kestrel was tested with.

## Parts

"Done" means built and tested. What each was tested against is in
[docs/coverage.md](docs/coverage.md).

| Part | Status |
|---|---|
| Docker collector, Trivy, static rules, storage, output | done |
| Kernel sensor for program starts, dashboard, release files | done |
| Shared model, rules over the whole graph, storage for many sources | done |
| AWS | done; not run against a real account |
| Azure | done; not run against a real account |
| Google Cloud | done; not run against a real project |
| Kubernetes and pod admission | done; tried on k3s only |
| Machines, images and code | done |
| Data classification | done; not run against a real account |
| Compliance reports | done; control ids not compared with the CIS documents |
| Cloud activity alerts | done; cloud logs tested with constructed events |
| Connection and file events, killing a process | done; tested on arm64 |
| Hub with users and scopes, new dashboard | done; not run behind a real TLS proxy |

## Risks

- **Breadth over depth.** Three clouds and Kubernetes is a large surface for a
  small tool. The answer is a short list of services per cloud, chosen because
  attack paths go through them, and a coverage page that names what is missing.
- **Provider APIs change.** Clients pin API versions. An answer that cannot be
  read is a warning, not a crash and not a pass.
- **Wrong policy evaluation** gives false paths or, worse, hides one. The
  evaluator is a pure function with a table of cases for each provider.
- **eBPF differs between kernels.** The sensor needs Linux 5.8 or newer with BTF
  and cgroup v2, and says so when they are absent.
- **Trivy's database changes daily**, so vulnerability results are not fixed.
  Tests use recorded Trivy output.

## Fit with the other products

Kestrel stands alone. Its JSON and SARIF output, its webhook and its hub's API
are the seams another tool would read.
