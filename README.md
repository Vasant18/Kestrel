# Kestrel

**Finds the containers on a Docker host that are both reachable and dangerous,
and tells you when something starts inside them.**

A vulnerability scanner hands you hundreds of lines and no order to fix them in.
Kestrel joins what is published to the network, what runs as root, what can touch
the host, what carries a secret and what has a known vulnerability, and reports
the places where those meet on one container. It then watches program starts in
the kernel, so a shell or a download tool inside a container is an alert with the
same context attached. It runs on the host itself: no account, no agent service,
no cloud.

## Where it sits

![Kestrel on a Docker host: it reads the Docker socket and the kernel, keeps one SQLite file, serves a local dashboard and can post to a webhook](docs/diagrams/where-it-sits.png)

Kestrel reads Docker over its socket and only ever sends `GET`. Nothing leaves
the host except Trivy's database download and, if you set one, your webhook.

## How it is used

### Day 1: what should I fix first?

```console
$ kestrel scan
kestrel: scanning; the first run downloads Trivy's database and can take minutes
Kestrel: 4 findings (3 critical, 1 high), scan INCOMPLETE
3 running containers found on unix:///var/run/docker.sock
warning: vulnerabilities of escape-risk, vuln-web may be missing: debian 10.9 is past end of life and its newer advisories are not published

CRITICAL  TOXIC-001  Internet-exposed root container with Critical CVE
  escape-risk is reachable from beyond this host, runs as root and has CVE-2018-25009 (CRITICAL in libwebp6).
  path: Network (beyond this host) -> escape-risk -> CVE-2018-25009

CRITICAL  TOXIC-001  Internet-exposed root container with Critical CVE
  vuln-web is reachable from beyond this host, runs as root and has CVE-2018-25009 (CRITICAL in libwebp6).
  path: Network (beyond this host) -> vuln-web -> CVE-2018-25009

CRITICAL  TOXIC-002  Internet-exposed container mounting sensitive host path
  escape-risk is reachable from beyond this host and mounts /var/run/docker.sock at /var/run/docker.sock.
  path: Network (beyond this host) -> escape-risk -> /var/run/docker.sock

HIGH      TOXIC-003  Exposed container with hardcoded secret in environment
  escape-risk is reachable from beyond this host and has a secret in AWS_SECRET_ACCESS_KEY.
  path: Network (beyond this host) -> escape-risk -> AWS_SECRET_ACCESS_KEY
```

Three containers, four attack paths, and one container that appears in three of
them. Start with `escape-risk`. This is the [test lab](lab/), which is built to
be weak; the secret in it is the example key from the AWS documentation, and
Kestrel prints its name, never its value.

"Incomplete" is deliberate. The image is past end of life, so the list of its
vulnerabilities cannot be trusted to be whole, and Kestrel says so.

### Day 30: it runs itself

A timer scans every six hours and the watcher stays on. A message reaches your
chat channel only when there are findings or a scan was incomplete. The
dashboard, on `127.0.0.1:8080`, draws the paths, lists the findings and shows
recent alerts.

```sh
kestrel scan --webhook https://hooks.slack.com/services/...   # or KESTREL_WEBHOOK
kestrel serve
```

For scripts and code scanning there is `--format json` and `--format sarif`, with
exit code 0 for clean, 1 for findings, 2 for errors and 3 for incomplete.

### The bad day: something is running inside a container

```console
$ kestrel watch
kestrel: watching program starts (containers running: 3, rules: 3)
2026-12-30T07:28:10Z  HIGH      RT-001  Shell started inside container: /bin/sh in vuln-web
  container: vuln-web (a7c965e3ebf2)  file: /bin/sh  pid: 14228  ppid: 14216  uid: 0
  blast radius: INTERNET_EXPOSED, ROOT, 34_CRITICAL_CVES
2026-12-30T07:28:10Z  HIGH      RT-002  Network reconnaissance or download tool executed: /usr/bin/wget in safe-app
  container: safe-app (d3bd82b6c7b9)  file: /usr/bin/wget  pid: 14264  ppid: 14258  uid: 10001
  blast radius: none
2026-12-30T07:28:10Z  CRITICAL  RT-003  Package manager executed at runtime (container drift): /sbin/apk in safe-app
  container: safe-app (d3bd82b6c7b9)  file: /sbin/apk  pid: 14258  ppid: 58850  uid: 10001
  blast radius: none
2026-12-30T07:28:14Z  HIGH      RT-001  Shell started inside container: /bin/bash in escape-risk
  container: escape-risk (c0735efcb7c8)  file: /bin/bash  pid: 15195  ppid: 15183  uid: 0
  blast radius: INTERNET_EXPOSED, ROOT, SENSITIVE_MOUNT, SECRETS_IN_ENV, 34_CRITICAL_CVES
kestrel: in total: 30 repeat alerts suppressed
```

The blast radius line is what the last scan knew about that container, so you can
tell a shell in a sealed worker from a shell in the one that holds your keys.

## Quick start

You need a Linux host with Docker Engine and the Compose plugin. It takes a few
minutes, most of it Trivy downloading its databases on the first scan.

```sh
git clone https://github.com/Vasant18/Kestrel.git
cd Kestrel
docker compose up -d --build
docker compose run --rm scan
```

Then open <http://127.0.0.1:8080>. On a remote host, tunnel to it first with
`ssh -L 8080:127.0.0.1:8080 user@host`.

The first scan, run this way inside the [test lab](lab/), printed (cut after the
first finding):

```console
$ docker compose run --rm scan
kestrel: scanning; the first run downloads Trivy's database and can take minutes
Kestrel: 4 findings (3 critical, 1 high), scan INCOMPLETE
6 running containers found on unix:///var/run/docker.sock
warning: vulnerabilities of escape-risk, vuln-web may be missing: debian 10.9 is past end of life and its newer advisories are not published

CRITICAL  TOXIC-001  Internet-exposed root container with Critical CVE
  escape-risk is reachable from beyond this host, runs as root and has CVE-2018-25009 (CRITICAL in libwebp6).
  path: Network (beyond this host) -> escape-risk -> CVE-2018-25009
```

Six containers: the three lab ones, plus Kestrel's dashboard, watcher and the
scan itself. It took about 7 minutes and exited 1, because there are findings.

To have something to find, use the test lab instead. It needs Go and Docker, and
keeps its weak containers inside a Docker-in-Docker container of their own:

```sh
./lab/lab.sh up
./lab/lab.sh kestrel scan
./lab/lab.sh down
```

Without Compose, build the binary with `make build` (Go 1.27 or newer) and
install [Trivy](https://github.com/aquasecurity/trivy), or build the image with
`make docker`. See [docs/deploy.md](docs/deploy.md).

## How it works

### 1. A finding is several facts about one container

![The scan: list and inspect containers, judge posture, add Trivy's vulnerabilities, build a graph, apply rules](docs/diagrams/scan.png)

A scan builds a graph: network, containers, vulnerabilities, host paths and
secret names. A rule names conditions that must all hold on the same container.
A root container that nothing can reach is not a finding; the same container with
a published port and a critical CVE is, and the path shows why.

"Exposed" means a published port bound to anything but loopback, host networking,
or sharing the network of such a container. Kestrel does not test your firewall.

### 2. It never calls an unfinished look clean

If Trivy is missing or fails, a container cannot be inspected, an image's
operating system is past end of life or a rule cannot be judged, the report says
`INCOMPLETE` with a warning for each reason. With no findings it still exits 3,
and says this is not a clean result.

### 3. Program starts, filtered to what matters

![The sensor: an eBPF tracepoint, then rule match, container lookup, repeat, healthcheck and rate limit filters before an alert](docs/diagrams/watch.png)

A small eBPF program on `sched_process_exec` sends every successful program start
to Kestrel, which drops most of them at once because no rule matches. What is
left is tied to a container by its cgroup, repeats and healthchecks are counted
rather than reported, and at most 20 alerts a minute leave per rule and
container. Every number it drops is logged.

## What you get

| Capability | Status |
|---|---|
| Attack paths from exposure, root, privileged, sensitive mounts, secrets and CVEs | ready |
| Own rules in YAML, for both scan and watch | ready |
| Table and JSON output, exit codes for scripts | ready |
| Local read-only dashboard | ready |
| Docker image with a pinned, checksum-verified Trivy; Compose file; systemd units | ready |
| SARIF 2.1.0 output, not validated against the schema | early |
| Runtime alerts with blast radius; tested on arm64 with a 7.0 kernel only | early |
| Slack, Discord and JSON webhooks; tested against a local receiver only | early |
| Kubernetes, then AWS, collectors | planned |
| Rules over network connections | planned |

## Configuration

The defaults work. These are the settings most people touch.

| Setting | Default | Meaning |
|---|---|---|
| `--db` | `./kestrel.db` | Database shared by `scan`, `watch` and `serve` |
| `KESTREL_WEBHOOK` or `--webhook` | none | Where findings and alerts are posted |
| `--rules` | built-in | Your own rules file, replacing the built-in ones |
| `--skip-cve` | `false` | Posture only; the scan is then marked incomplete |
| `--trivy` | `trivy` on `PATH` | Trivy program |
| `--docker-host` | local socket | `unix://` address of Docker |
| `--port`, `--addr` | `8080`, `127.0.0.1` | Where the dashboard listens |

Every flag, variable, rule condition and limit is in
[docs/configure.md](docs/configure.md).

## Running it for real

![A timer runs the scan, a service runs the watcher, both write one database, and the dashboard is reached over an SSH tunnel](docs/diagrams/deployment.png)

| Question | Answer |
|---|---|
| Requirements | Docker Engine on a Unix socket. `watch`: Linux 5.8+ with BTF and cgroup v2, root or `CAP_BPF` and `CAP_PERFMON` |
| Sizing | About 23 MiB idle for the watcher, 22 MiB for the dashboard; Trivy's cache took 3.4 GB |
| Topology | One install per host. Hosts can share one chat channel; there is no central view |
| Data | One SQLite file, readable by its owner only: the last 20 scans and up to 100,000 alerts |
| Upgrade | Rebuild or replace the binary and restart |
| Backup | Copy the database with Kestrel stopped |
| Health and logs | Logs on standard error; `/api/findings` shows the age and completeness of the last scan |

[docs/deploy.md](docs/deploy.md) covers Compose and systemd and works through a
two-host example. [docs/operate.md](docs/operate.md) covers health, upgrades,
backup, restore drills and common failures.

## Security model

Kestrel needs powerful access: the Docker socket is control of the host, and the
watcher loads a kernel program. What it does with that is narrow.

- The Docker client can only send `GET` requests.
- A secret's value is never put in a finding, the database, a log or any output.
- Text chosen by containers is stripped of control characters before it reaches
  your terminal.
- An image reference cannot become an option to Trivy, and Trivy runs where no
  configuration file can hide results.
- The dashboard answers only `GET` and `HEAD`, only for a known `Host` name, and
  listens on loopback unless you say otherwise.
- Webhooks must be `https`, redirects are refused, and the URL's token never
  appears in an error.
- A rules file with a mistake does not load.

These are each held by tests (`make test`).

**What it does not protect against.** Kestrel is an alarm, not a lock.

- It blocks and kills nothing.
- The watcher matches program names. A renamed tool, a script run under its own
  name, a program run from a file descriptor, or a start timed like a slow
  healthcheck is not reported.
- It does not see network connections or file access.
- It looks at running containers, not stopped ones or images in a registry.
- An image whose package database was removed can show no vulnerabilities for
  its system packages without being marked incomplete.
- Someone with root on the host, or with the Docker socket, can stop it or change
  its database.
- The dashboard has no login. Do not publish it.

Kestrel has not had an outside security audit. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Measured results

One arm64 laptop running Docker Desktop (Linux 7.0 kernel), inside the lab: three
containers from two images, unless a row says otherwise.

| Measurement | Result |
|---|---|
| First scan, empty Trivy cache (two runs, the second with Kestrel's own containers too) | 7 to 7.5 minutes, mostly downloads |
| Scan with a warm cache | 0.6 s, largest process 133 MiB |
| Scan with `--skip-cve` | 0.01 s, 12 MiB |
| Watcher, idle | about 23 MiB resident |
| Dashboard | about 22 MiB resident |
| Database after a few scans | under 1 MB |

Nothing here says how it behaves with hundreds of containers, or how many program
starts a second the watcher keeps up with. Neither has been measured.

## Works with

| With | How |
|---|---|
| Docker Engine | Read-only, over its Unix socket |
| Trivy | Supplies the vulnerabilities, one run per image |
| Slack, Discord, your own endpoint | Webhooks; anything not Slack or Discord gets JSON |
| Code scanning tools | SARIF 2.1.0 or JSON output |
| systemd, Docker Compose | Units in `examples/`, `docker-compose.yml` |

Kestrel stands alone today. It sits beside other tools from the same author, none
of which it is wired to: [ARK](https://github.com/Vasant18/ARK) (backup store
that cannot be wiped), [Haven](https://github.com/Vasant18/Haven) (finds
ransomware in backups), [Inquest](https://github.com/Vasant18/Inquest) (were we
breached, from logs), [VEIL](https://github.com/Vasant18/Veil) (firewall for AI
traffic), [Rewind](https://github.com/Vasant18/Rewind) (undo for AI agents),
[WAYNE](https://github.com/Vasant18/Wayne) (safe runtime for agents) and
[KRYPT](https://github.com/Vasant18/KRYPT) (quantum-safe backup vault).

## Status and support

Version v0.1.0. This is an early release, not audited. It covers one Docker host
per install.

Questions and bugs go to the repository's issues; security reports go through
[SECURITY.md](SECURITY.md). To build and test, see
[CONTRIBUTING.md](CONTRIBUTING.md). The design is in [DESIGN.md](DESIGN.md) and
[docs/architecture.md](docs/architecture.md).

Licence: [Apache 2.0](LICENSE).
