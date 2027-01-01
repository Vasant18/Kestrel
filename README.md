# Kestrel

**Finds what is both reachable and dangerous in your containers, clusters and
clouds, and tells you what is happening inside them.**

A scanner hands you hundreds of lines and no order to fix them in. Kestrel puts
Docker, Linux machines, images, code, Kubernetes, AWS, Azure and Google Cloud
into one graph: what the internet can reach, what is weak on it, which identity
it runs as and what that identity can open. The findings at the top are the ones
where those meet. It also watches containers and audit logs, so a shell in a
container or a bucket made public is an alert. It is one program with one
database file, and it runs where you run it. There is no service to sign up to.

## Where it sits

![Kestrel reads Docker, machines, code, Kubernetes and three clouds, keeps one SQLite database, and reports to a terminal, a dashboard, a hub or a webhook](docs/diagrams/where-it-sits.png)

The scanners only read. What leaves your machine is what you point it at: calls
to your own cluster and cloud APIs, Trivy's database downloads, and, if you set
them, your webhook and your hub.

## How it is used

### Day 1: what should I fix first?

Sign in the way you do for the provider's own tools, then scan:

```sh
kestrel permissions aws          # the smallest policy a scan needs
kestrel scan aws --sample-data
```

Part of what that prints. This output is from the test account that the test
suite serves locally, not from a real AWS account:

```console
Kestrel: 24 findings (4 critical, 4 high, 9 medium, 7 low), scan INCOMPLETE
signed in with environment variables
AWS account 111122223333 (aws:111122223333): 1 machine, 2 buckets, 3 identities
warning: aws: ec2:DescribeSnapshotAttribute was denied for snap-00000000000000003
warning: PATH-001 could not be judged for web: its vulnerabilities are not known
...
CRITICAL  PATH-006  Data store that is open to anyone holds sensitive data
  website-assets holds payment-card. It lets people in without a sign-in.
  category: attack-path  resource: website-assets (bucket)
  path: website-assets -> payment-card
  fix: Turn off public access to the store, then treat the data as disclosed.
...
HIGH      PATH-004  Resource on the internet runs with administrator rights
  web is reachable from the internet and runs as web, which controls AWS account 111122223333. One mistake in what it runs gives an attacker the whole account or cluster.
  category: attack-path  resource: web (machine)
  path: Internet -> web -> web -> AWS account 111122223333
  fix: Give the resource an identity with only the rights it uses.
```

Three of the twenty-four findings are attack paths, which say how somebody gets
to data or to the account. Start there. "Incomplete" is deliberate: a request was
refused and vulnerabilities were not read, so Kestrel says what it could not
judge instead of passing it.

### One graph across sources

Scan more than one thing into the same database and the paths cross them: a pod
whose service account takes a cloud role, and the bucket that role reads.

```sh
kestrel scan                     # the containers of this machine
kestrel scan code ~/src/shop     # dependencies, Terraform, secrets
kestrel scan kubernetes
kestrel scan aws
kestrel findings --severity HIGH
kestrel report --framework cis-aws-5.0.0
```

The report says how far it got, including what it does not cover. From the same
test account:

```console
CIS AWS Foundations Benchmark 5.0.0: Kestrel covers 25 of 63 controls.
The evaluation was INCOMPLETE: a pass or "no resources" speaks only for what could be read.
fail 10, unknown 0, pass 2, pass (partly checked) 3, no resources 10, not covered 38, total 63
```

### Day 30: it runs itself

A timer scans every few hours, a watcher stays on, and a webhook gets a message
when there are findings or a scan was incomplete. One team can keep one database.
More than one team or machine sends to a hub, with sign-ins and workspaces:

```sh
kestrel serve --hub --db hub.db                      # on the hub
KESTREL_HUB_TOKEN=... kestrel scan aws --hub https://kestrel.example.com
```

### The bad day: something is running inside a container

Output of version v0.1.0 in the [test lab](lab/):

```console
$ kestrel watch
kestrel: watching program starts (containers running: 3, rules: 3)
2026-12-30T07:28:10Z  HIGH      RT-001  Shell started inside container: /bin/sh in vuln-web
  container: vuln-web (a7c965e3ebf2)  file: /bin/sh  pid: 14228  ppid: 14216  uid: 0
  blast radius: INTERNET_EXPOSED, ROOT, 34_CRITICAL_CVES
2026-12-30T07:28:10Z  CRITICAL  RT-003  Package manager executed at runtime (container drift): /sbin/apk in safe-app
  container: safe-app (d3bd82b6c7b9)  file: /sbin/apk  pid: 14258  ppid: 58850  uid: 10001
  blast radius: none
2026-12-30T07:28:14Z  HIGH      RT-001  Shell started inside container: /bin/bash in escape-risk
  container: escape-risk (c0735efcb7c8)  file: /bin/bash  pid: 15195  ppid: 15183  uid: 0
  blast radius: INTERNET_EXPOSED, ROOT, SENSITIVE_MOUNT, SECRETS_IN_ENV, 34_CRITICAL_CVES
```

The blast radius line is what the last scan knew about that container. For a
cloud or a cluster, `kestrel watch aws|azure|gcp|kubernetes` reads the audit log
and alerts on changes such as a trail stopped or a role given to everyone.

## Quick start

For Docker you need a Linux host with Docker Engine and the Compose plugin. Most
of the first run is Trivy downloading its databases.

```sh
git clone https://github.com/Vasant18/Kestrel.git
cd Kestrel
docker compose up -d --build
docker compose run --rm scan
```

Then open <http://127.0.0.1:8080>. On a remote host, tunnel to it first with
`ssh -L 8080:127.0.0.1:8080 user@host`.

For a cluster or a cloud, build the program (Go 1.27 or newer) and sign in with
your usual tools:

```sh
make build
./bin/kestrel permissions kubernetes | kubectl apply -f -
./bin/kestrel scan kubernetes
./bin/kestrel serve
```

`kestrel permissions aws`, `azure` or `gcp` prints the policy or role to create in
that cloud.

Vulnerabilities come from [Trivy](https://github.com/aquasecurity/trivy), which
Kestrel runs as a program. Without it the scan still judges settings and paths,
and says it is incomplete. The Docker image has a pinned Trivy inside.

To have something to find, use a test lab. Both need Docker and keep their weak
workloads inside a container of their own:

```sh
./lab/lab.sh up && ./lab/lab.sh kestrel scan      # weak containers
./lab/kubernetes/lab.sh up                        # a weak k3s cluster
```

## How it works

### 1. Everything becomes nodes and edges

![Collectors turn each source into one scan document, the engine links them into a graph, and posture and attack path rules judge it](docs/diagrams/scan.png)

Each collector writes one scan of one source: resources, their properties and how
they relate. The engine joins the latest scans into one graph, links the things
that are the same (a cluster node and the cloud machine under it, a workload's
image and the repository it was built from) and applies the rules. A posture rule
judges one resource. An attack path rule follows edges from the internet, a
vulnerability or a leaked key to data or administrator rights.

### 2. It never calls an unfinished look clean

A property that could not be read is unknown, not passing. A refused request, a
missing Trivy or an old source makes the report `INCOMPLETE`, with a warning for
each reason. With no findings it still exits 3.

### 3. Watching

![The sensor reads program starts, connections and files from the kernel; audit log readers poll the cloud and cluster logs; both go through rules to alerts](docs/diagrams/watch.png)

On a Linux host a small eBPF program sends program starts, connections, opened
files and socket files to Kestrel. It ties each one to a container, counts
repeats and healthchecks, and limits the rate. For clouds and clusters there is
no agent: Kestrel reads the audit log, so it hears of an event after it happened.

## What you get

"Ready" was run against the real thing. "Early" was tested only against stand-ins,
or on one kind of system.

| Capability | Status |
|---|---|
| Docker scan with attack paths, own rules, JSON and CSV output, dashboard | ready |
| Images, a Linux machine, a code directory (through Trivy 0.77.0) | early |
| Kubernetes: workloads, access rules, exposure; tried on k3s 1.34 only | early |
| Admission webhook that warns or refuses; tried on k3s only | early |
| AWS: identities, network, storage, compute, databases, logging; never run on a real account | early |
| Azure and Google Cloud; never run on a real subscription or project | early |
| Sensitive data sampling in cloud object stores (`--sample-data`) | early |
| Attack paths across sources | early |
| Compliance reports for eight frameworks, with what is not covered | early |
| Runtime alerts, and `--kill RULE` to end a process; arm64 with a 7.0 kernel only | early |
| Audit log alerts for AWS, Azure, Google Cloud and Kubernetes; documented event forms | early |
| Hub with users, roles, workspaces and source tokens; not tried behind a real proxy | early |
| SARIF 2.1.0 output, not validated against the schema | early |
| Slack, Discord and JSON webhooks; tried against a local receiver only | early |

335 rules: 242 on settings, 13 attack paths, 4 on one container, 16 for runtime
and 60 for audit logs. `kestrel rules` lists them. [docs/coverage.md](docs/coverage.md)
says for each source what is read, what is judged and what is not.

The frameworks are CIS for AWS, Azure, Google Cloud and Kubernetes, PCI DSS,
SOC 2, ISO 27001 and NIST CSF. Kestrel covers part of each, describes controls in
its own words and is not an audit.

## Configuration

The defaults work. These are the settings most people touch.

| Setting | Default | Meaning |
|---|---|---|
| `--db` | `./kestrel.db` | Database shared by `scan`, `watch`, `findings`, `report` and `serve` |
| `--fail-on` | `LOW` | Lowest severity that makes `scan` exit 1 |
| `--format` | `table` | `table`, `json`, `csv` or `sarif` |
| `KESTREL_WEBHOOK` or `--webhook` | none | Where findings and alerts are posted |
| `--hub`, `KESTREL_HUB_TOKEN` | none | Send the scan or the alerts to a hub |
| `--rules` | built-in | Your own rules file, replacing the built-in ones |
| `--sample-data` | off | Read the start of some stored objects to find personal data and keys |
| `--region`, `--subscription`, `--project` | all enabled, or the one signed in to | What to scan |
| `--skip-cve` | off | Leave vulnerabilities out; the scan is then incomplete |
| `--port`, `--addr` | `8080`, `127.0.0.1` | Where `serve` listens |

Every flag, variable, rule condition and limit is in
[docs/configure.md](docs/configure.md).

Exit codes: 0 nothing found, 1 findings, 2 error, 3 incomplete.

## Running it for real

![A timer scans the cloud and the cluster, sensors watch the hosts, all of them send to one hub behind TLS, and people sign in to its dashboard](docs/diagrams/deployment.png)

| Question | Answer |
|---|---|
| Requirements | Scans: any Linux or macOS machine that reaches the APIs. Docker: the engine's Unix socket. `watch` on a host: Linux 5.8+ with BTF and cgroup v2, root or `CAP_BPF` and `CAP_PERFMON` |
| Sizing | Docker only: about 23 MiB idle for the watcher, 22 MiB for the dashboard; Trivy's cache took 3.4 GB. Large clouds and clusters have not been measured |
| Topology | One machine with one database, or a hub that scanners and sensors send to |
| Data | One SQLite file, readable by its owner only: the last 5 scans of each source and up to 100,000 alerts for each workspace |
| Secrets | Cloud and cluster logins are the provider's own and are not stored. Tokens and webhooks come from the environment or a file |
| Upgrade | Replace the program and restart |
| Backup | Copy the database with Kestrel stopped |
| Health and logs | Logs on standard error; the dashboard shows the age and completeness of each source |

[docs/deploy.md](docs/deploy.md) covers Compose, systemd and the hub with worked
examples, [docs/hub.md](docs/hub.md) users and tokens, and
[docs/operate.md](docs/operate.md) health, upgrades, backup and common failures.

## Security model

Kestrel needs powerful access: read access to your clouds, the Docker socket, and
for the watcher a kernel program. What it does with that is narrow.

- A request that is not on a provider's read list is not signed or sent. The
  Docker client can only send `GET`.
- A cloud credential goes only to that provider's hosts. `kestrel scan` without a
  source looks for none.
- Kubernetes and cloud secret values are never asked for. A secret found in a
  setting is named, never copied into a finding, the database, a log or output.
- Sampled objects are classified and thrown away; only the kind of data is kept.
- Text from containers and clouds is stripped of control characters before it
  reaches your terminal.
- Nothing is killed unless you name the rule with `--kill`, and then only a
  container's process that is still the one that raised the event.
- The dashboard listens on loopback unless you say otherwise and refuses unknown
  `Host` names. A hub has sign-ins, and a token can change only its own source.
- A rules file with a mistake does not load.

These are held by tests (`make test`).

**What it does not protect against.** Kestrel is an alarm first.

- `--kill` acts after the program has started. It limits damage, it does not
  prevent it. Nothing in a cloud is stopped or changed.
- The sensor does not see io_uring, 32-bit programs, UDP sent without connecting,
  or a file reached through a link or another mount. Program names can be
  imitated.
- Audit log alerts come minutes later, and an event that becomes readable more
  than 30 minutes late can be missed.
- No finding does not mean safe. It means no rule failed on what was read.
- Azure and Google Cloud group membership, organisation policies and machine
  disks are not read. Windows machines and function code are not read.
- The local dashboard (without `--hub`) has no login. Do not publish it.
- Admission callers are not authenticated, and the webhook lets objects through
  when it is down.
- Trivy downloads the remote Terraform modules that scanned code names. Scan
  code you do not trust with outgoing traffic blocked.
- Someone with root on the host, or write access to the database, can change what
  Kestrel says.

Kestrel has not had an outside security audit. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Measured results

Version v0.1.0 on one arm64 laptop running Docker Desktop (Linux 7.0 kernel),
inside the lab: three containers from two images.

| Measurement | Result |
|---|---|
| First scan, empty Trivy cache | 7 to 7.5 minutes, mostly downloads |
| Scan with a warm cache | 0.6 s, largest process 133 MiB |
| Scan with `--skip-cve` | 0.01 s, 12 MiB |
| Watcher, idle | about 23 MiB resident |
| Dashboard | about 22 MiB resident |
| Database after a few scans | under 1 MB |

Nothing here says how it behaves with hundreds of containers, thousands of cloud
resources, or how many events a second the watcher keeps up with. None of that
has been measured.

## Works with

| With | How |
|---|---|
| Docker Engine, Kubernetes | Read-only API calls; an admission webhook if you install it |
| AWS, Azure, Google Cloud | Their APIs with their own sign-ins; no SDK |
| Trivy | Vulnerabilities, misconfigurations and secrets |
| Slack, Discord, your own endpoint | Webhooks; anything not Slack or Discord gets JSON |
| Code scanning tools | SARIF 2.1.0, JSON or CSV output |
| systemd, Docker Compose | Units in `examples/`, `docker-compose.yml` |

Kestrel stands alone. Other tools from the same author, none of which it is wired
to: [ARK](https://github.com/Vasant18/ARK) (backup store that cannot be wiped),
[Haven](https://github.com/Vasant18/Haven) (finds ransomware in backups),
[Inquest](https://github.com/Vasant18/Inquest) (were we breached, from logs),
[VEIL](https://github.com/Vasant18/Veil) (firewall for AI traffic),
[Rewind](https://github.com/Vasant18/Rewind) (undo for AI agents),
[WAYNE](https://github.com/Vasant18/Wayne) (safe runtime for agents) and
[KRYPT](https://github.com/Vasant18/KRYPT) (quantum-safe backup vault).

## Status and support

An early version, not audited. Most of what reaches beyond one Docker host has
been tried only against stand-ins; the table under [What you get](#what-you-get)
says which.

Questions and bugs go to the repository's issues; security reports go through
[SECURITY.md](SECURITY.md). To build and test, see
[CONTRIBUTING.md](CONTRIBUTING.md). The design is in [DESIGN.md](DESIGN.md) and
[docs/architecture.md](docs/architecture.md).

Licence: [Apache 2.0](LICENSE).
