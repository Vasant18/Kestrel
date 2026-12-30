# Kestrel architecture

What a builder needs to start without guessing. `DESIGN.md` says why.

## Packages

| Package | Job | May import (besides the standard library) |
|---|---|---|
| `internal/model` | Shared types and property names | nothing |
| `internal/sanitize` | Clean untrusted text before output | nothing |
| `internal/dockerapi` | Read-only Docker client over the Unix socket | nothing |
| `internal/collector` | Turn Docker and Trivy data into nodes and edges | model, dockerapi |
| `internal/rules` | Load and check YAML rules | model |
| `internal/graph` | Graph, toxic combinations, snapshot and alert storage | model, rules |
| `internal/sensor` | eBPF program, event reader, container lookup, enrichment, alerting | model, sanitize, rules, dockerapi |
| `internal/notify` | Terminal, JSON, SARIF and webhook output | model, sanitize |
| `internal/server` | REST API and dashboard | model, graph, sanitize, web |
| `web` | The dashboard file, embedded | nothing |
| `cmd/kestrel` | Wiring and flags | all of the above |

`internal/sensor` must not import `internal/graph`: it declares the small
interface it needs and `cmd/kestrel` passes the store in.

## Core types

`internal/model/types.go` holds `Node`, `Edge`, `Finding`, `RuntimeEvent` and
`EnrichedAlert`. Their fields and JSON names are fixed. `props.go` holds the
property names; no package spells a property name as a string literal.

```go
type Collector interface {
	Collect(ctx context.Context) ([]model.Node, []model.Edge, error)
}

type Notifier interface {
	SendFindings(ctx context.Context, findings []model.Finding) error
	SendAlert(ctx context.Context, alert model.EnrichedAlert) error
}
```

## Graph identifiers

| Node | ID | Label |
|---|---|---|
| Network | `internet` | `Network (beyond this host)` |
| Container | `container:<full 64-hex id>` | container name |
| CVE | `cve:<CVE or advisory id>` | the same id |
| Host path | `hostpath:<cleaned absolute path>` | the path |
| Secret | `secret:<first 12 of container id>:<VARIABLE>` | the variable name |

Edges: `internet -EXPOSES-> container`, `container -HAS_CVE-> cve` (severity,
package and version are on the edge, because they differ per image),
`container -MOUNTS-> hostpath` (target, read-write), `container -HAS_SECRET->
secret`.

## What the Docker collector decides

- **Only running containers** are listed.
- **Exposed**: any published port bound to an address that is not loopback
  (an empty address means all addresses). A container with host networking is
  exposed, with the reason recorded.
- **Root**: the configured user is empty, `root`, or UID `0`, with or without a
  group part.
- **Privileged**: the privileged flag, or added capability `ALL` or `SYS_ADMIN`.
- **Sensitive mount**: a bind mount whose source is `/`, is one of `/etc`,
  `/proc`, `/sys`, `/root`, `/boot`, `/dev`, `/run`, `/var/run`,
  `/var/lib/docker`, `/var/lib/kubelet`, is inside one of those, or contains one
  of them (`/var`). Any source whose file name is `docker.sock`,
  `containerd.sock`, `crio.sock` or `podman.sock` is sensitive. Read-only mounts
  of `/etc/localtime`, `/etc/timezone` and `/etc/resolv.conf` are not.
- **Secret**: the value has a well-known format (AWS access key id, GitHub
  token, private key block, URL with a password, `sk-` key), or the variable
  name looks like a credential (secret, password, token, API key, access key,
  private key, credential) and the value is not empty, an on/off switch word or
  a path under `/run/secrets/`. A name that does not end as a password or secret
  key does is also left alone when the value is a number, a duration or a file
  path. Names ending `_FILE` or `_PATH` are
  ignored unless the value has a known format.
- **Volumes**: a local volume that bind-mounts a host directory is judged like a
  bind mount. Volumes of other drivers are not looked into.
- **Swarm**: a service's published ports do not show on its containers, so the
  scan warns that their exposure is unknown.
- A container that cannot be inspected is a warning. The container list is read
  one entry at a time and may be up to 512 MiB.

## What the Trivy runner does

- Runs `trivy image --format json --quiet --scanners vuln --image-src docker
  --disable-telemetry --skip-version-check --timeout <limit> -- <image id>`,
  only for an image id matching `sha256:[0-9a-f]{64}`.
- One run per image per scan. Timeout 30 minutes per image, long enough for the
  database downloads of a first run. Output limit 64 MiB.
- Trivy runs in a new empty directory and without the `TRIVY_` variables that
  filter a report (cache and database locations are passed on), so a
  `trivy.yaml` or `.trivyignore` lying around cannot hide anything.
- The scan is marked incomplete, with a warning, when the operating system's
  packages were not checked, when no operating system was recognised (an image
  built from `scratch`, or with its release files removed), or when the
  operating system is past end of life.
- Each container node carries `cve_scan`: `ok`, `failed` (with the reason),
  `unavailable` (no Trivy) or `skipped` (`--skip-cve`).
- A missing Trivy is not an error for the scan: posture rules still run, the
  scan is marked incomplete, and the message says how to install it.

## Rules

YAML with `static_rules` and `runtime_rules`. Unknown fields, duplicate ids,
unknown severities, a static rule with no condition and a runtime rule with no
binaries are load errors. `scan` refuses a file with no `static_rules` and
`watch` one with no `runtime_rules`. Severities: `CRITICAL`, `HIGH`, `MEDIUM`,
`LOW`.

Static conditions (all that are set must hold): `internet_exposed`, `is_root`,
`privileged`, `sensitive_mount`, `has_secret` (booleans; only `true` is
allowed), and `min_cve_severity`.

| Rule | Severity | Combination |
|---|---|---|
| `TOXIC-001` | critical | exposed, root, critical CVE |
| `TOXIC-002` | critical | exposed, sensitive host mount |
| `TOXIC-003` | high | exposed, secret in environment |
| `TOXIC-004` | critical | exposed, privileged |
| `RT-001` | high | shell started in a container |
| `RT-002` | high | download or network tool started |
| `RT-003` | critical | package manager started |

A finding's id is `<rule id>:<first 12 of container id>`. Its path starts at
`internet` when the container is exposed, then the container, then one evidence
node per condition (for CVEs, the first by id at the highest severity).
Findings sort by severity, rule id, container name.

If every other condition of a rule holds but the CVE condition cannot be judged
because the container has no vulnerability data, the scan records a warning
naming the rule and the container and is marked incomplete.

## Storage

SQLite through `modernc.org/sqlite`, file mode `0600`, WAL, busy timeout,
`PRAGMA user_version = 1`. Opening a database with a newer version is an error.

The database and its `-wal`, `-shm` and `-journal` files must be regular files
owned by the user running Kestrel (for root, the owner of the directory also
counts). The database file stays open until SQLite has closed it, because
closing any descriptor of a file drops the process's locks on it, which let a
`scan` silently discard what `watch` had written. Open a database once per
process.

| Table | Holds |
|---|---|
| `snapshots` | time, complete flag, warnings |
| `nodes`, `edges`, `findings` | rows of one snapshot |
| `alerts` | runtime alerts, newest kept, at most 100,000 |

The newest 20 snapshots are kept. A snapshot is written in one transaction.

```go
type Snapshot struct {
	ID       int64
	TakenAt  time.Time
	Complete bool
	Warnings []string
	Nodes    []model.Node
	Edges    []model.Edge
	Findings []model.Finding
}

func Open(path string) (*Store, error)
func (s *Store) SaveSnapshot(ctx context.Context, snap *Snapshot) error
func (s *Store) LatestSnapshot(ctx context.Context) (*Snapshot, error) // nil, nil when empty
func (s *Store) SaveAlert(ctx context.Context, a model.EnrichedAlert) error
func (s *Store) Alerts(ctx context.Context, limit int) ([]model.EnrichedAlert, error) // newest first
```

## Sensor

- Program on `tracepoint/sched/sched_process_exec`: successful starts through
  `execve` and `execveat`.
- Needs Linux 5.8 or newer with BTF, cgroup v2, and root or `CAP_BPF` and
  `CAP_PERFMON`. When one is missing, `watch` says which and stops.
- Event: pid, ppid, uid, cgroup id, `comm[16]`, `filename[256]`. 256 KiB ring
  buffer. Events that do not fit are counted in a map and reported.
- Built with `bpf2go` for little-endian targets from a small header that
  declares only the fields used (CO-RE). The compiled object and Go file are
  committed, so `go build` needs no clang. `make generate` rebuilds them in a
  container.
- Container lookup: the cgroup id is the inode of the container's cgroup
  directory (cgroup v2). Kestrel walks the cgroup tree for directory names
  holding a 64-hex id, including their subdirectories, and walks again when it
  sees an unknown id. `/proc/<pid>/cgroup` is a fallback only when Kestrel is in
  the initial PID namespace, since elsewhere the kernel's PIDs name other
  processes. Negative results are cached, with a bound.
- Container names come from the Docker socket, refreshed when a container
  starts. Without Docker, alerts carry the id alone.
- A runtime rule matches the base name of the file run, or the process name.
- The same rule, container and file within 10 seconds is one alert; the number
  suppressed is reported.
- One rule raises at most 20 alerts a minute from one container, since a program
  can be given a new name each time. The rest are counted and logged once a
  minute. At 100,000 stored alerts the oldest go.
- What a container's healthcheck runs is alerted the first time; later starts
  that come on the healthcheck's schedule (at least three quarters of its
  interval after the last) are counted instead. A start off schedule is
  alerted.

What the sensor does not see, by design of matching the program's name:

- a tool run through another name (`ld-musl-*.so.1 /bin/busybox wget`, a copy or
  a link under a new name);
- a script, which is reported under its own name rather than its interpreter's;
- a program run from a file descriptor, whose name may be a number;
- network or file activity by a program that was already running;
- a start timed to look like a healthcheck that hangs or takes more than half
  its interval.

### Blast radius tags

`INTERNET_EXPOSED`, `ROOT`, `PRIVILEGED`, `SENSITIVE_MOUNT`, `SECRETS_IN_ENV`,
`<n>_CRITICAL_CVES`, `CVES_UNKNOWN`, and `NOT_IN_LAST_SCAN` when the latest
snapshot does not hold the container. The newest snapshot is reloaded while
watching.

## Output

- Terminal: a summary line, how many containers were found on which Docker
  socket, warnings, then each finding with its path. Every
  untrusted string goes through `internal/sanitize`.
- JSON: `{"schema_version":1,"complete":bool,"warnings":[],"findings":[]}`.
- SARIF 2.1.0: one run, rules listed, a logical location per container.
  `executionSuccessful` is false for an incomplete scan.
- Webhook: Slack and Discord hosts get their own message shape with mentions
  disabled, findings before warnings; other URLs get JSON. HTTPS except to loopback, no redirects, 10
  second timeout, errors name the host only. While watching, sending is queued
  (100) so it never stalls event reading; drops are counted.

## Commands

| Command | Flags |
|---|---|
| `kestrel scan` | `--format table\|json\|sarif`, `--db`, `--webhook`, `--rules`, `--trivy`, `--skip-cve`, `--docker-host` |
| `kestrel watch` | `--rules`, `--db`, `--webhook`, `--containers-only` (default true), `--docker-host` |
| `kestrel serve` | `--port` (8080), `--addr` (127.0.0.1), `--db`, `--allow-host` |
| `kestrel --version` | prints `kestrel vX.Y.Z (commit, date)` |

`--db` defaults to `./kestrel.db`. `KESTREL_WEBHOOK` sets the webhook without
putting the token in the process list. `--docker-host` accepts `unix://` only
and defaults to `DOCKER_HOST`, then `unix:///var/run/docker.sock`.

Exit codes of `scan`: 0 complete and nothing found, 1 findings, 2 error,
3 incomplete and nothing found.

`scan` posts to the webhook only when there are findings or the scan is
incomplete. A delivery that fails exits 2.

## Dashboard and API

`GET /api/graph`, `/api/findings`, `/api/alerts?limit=`. Only `GET` and `HEAD`.
The Host header must name loopback or an `--allow-host` value. Responses carry a
strict content security policy and `X-Content-Type-Options: nosniff`, and
have hidden and reordering characters replaced. The page
is one file with no outside requests; it builds the DOM with `textContent` and
SVG elements, never `innerHTML`, and polls for new alerts. The graph shows the
nodes on finding paths and counts the other CVEs.

## Lab

`lab/docker-compose.lab.yml` has `safe-app` (non-root, nothing published),
`vuln-web` (root, `8081:80`, `nginx:1.18`) and `escape-risk` (`8082:80`, the
Docker socket mounted, a fake AWS key in the environment). `lab/lab.sh` runs it
inside a Docker-in-Docker container so nothing is published on the host machine.

## Invariants, each held by a test

1. A secret value never appears in a node, edge, finding, database, log or
   output.
2. A scan that could not judge something is not reported as complete.
3. No untrusted string reaches a terminal with control characters.
4. The Docker client sends only `GET`.
5. A webhook URL's path and query never appear in an error or log.
6. The dashboard refuses a foreign Host header and any write method.
7. A rules file with a mistake fails to load.
8. An image reference can not become a Trivy option.

## Done means

| Part | Accepted when |
|---|---|
| Lab | the three containers start |
| Scan | the lab flags `vuln-web` (`TOXIC-001`) and `escape-risk` (`TOXIC-002`, `TOXIC-003`) and nothing for `safe-app` |
| Watch | `curl` run in `vuln-web` raises `RT-001` or `RT-002` with its blast radius |
| Serve | the dashboard shows real scan data and live alerts |
| Release files | `make dist` builds the archives and checksums, and the README quick start works from a clean clone |
