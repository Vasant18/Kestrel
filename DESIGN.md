# Kestrel design

## The problem

"We run some services in Docker on a Linux box or two. A scanner gives us
hundreds of CVEs and no idea which to fix first. If someone did get in, we
would not know."

Kestrel answers two questions on one host:

1. Which containers can be reached from the network **and** are dangerous if
   broken into?
2. What is starting inside those containers right now, and how bad is it if
   that container is compromised?

## Goals

- One static binary. No server, database or language runtime to install.
  Vulnerability findings also need Trivy and its database on the host.
- Findings are combinations of facts with the path that connects them, not a
  flat CVE list.
- Runtime alerts carry the exposure of the container they came from.
- Missing data is reported as missing. Kestrel never says "clean" when it could
  not look.

## Not goals

- Blocking or killing anything. Kestrel observes and reports.
- Kubernetes and cloud accounts. The collector interface leaves room for them.
- Replacing a vulnerability scanner. Kestrel runs Trivy and reads its output.
- Cloud posture management. This is one host.

## Shape

```
Docker socket ─┐
               ├─> collectors ─> graph ─> static rules ─> table / JSON / SARIF / webhook
Trivy ─────────┘                   │
                                 SQLite ───────────────────────────> dashboard
                                   │
kernel exec events ─> sensor ─> enricher ─> runtime rules ─> alerts
```

## Data

A graph of nodes (the network, containers, CVEs, host paths, secrets) and edges
(exposes, has CVE, mounts, has secret). A snapshot of the graph and its findings
is saved to SQLite by each scan. Runtime alerts are appended to the same file.

## Threat model for Kestrel itself

| Threat | Answer |
|---|---|
| Container names, image contents, file names and arguments are written by an attacker | Size limits, no execution, and one sanitizer before any terminal, webhook or web output |
| Kestrel reads secrets while inventorying | Only the variable name is kept. No value, hash or length is stored or printed |
| The Docker socket is root on the host | Kestrel only sends read requests, through a small client with no write calls |
| The dashboard shows a map of weak points | It listens on localhost, checks the Host header, and has no write routes |
| A webhook URL contains a token | Never logged; HTTPS required except to localhost; redirects refused |
| A tampered Trivy binary | The images and lab we ship pin a version and check it against a checksum committed here. A Trivy the user installed is outside that pin |
| A flood of events hides an attack | Dropped events and suppressed alerts are counted and reported |

## Honest limits

- "Exposed" means a port is published beyond localhost. Kestrel does not know
  about firewalls, NAT or load balancers. Containers on host networking are
  treated as exposed. Containers on macvlan or ipvlan networks are not detected
  as exposed.
- "Root" means the container's configured user is root or unset. A named user
  mapped to UID 0 inside the image is not detected. User namespace remapping is
  not considered.
- The sensor sees successful program starts. It does not see network
  connections, file access, or code that runs inside an already running process.
- Rules match program names. A renamed or copied binary is not matched.
- An attacker with root on the host can stop Kestrel or alter its database.
- Secret detection is by variable name and well-known value formats. It will
  miss some and flag some that are harmless.
- Only running containers are scanned.
- Trivy runs with the same rights as Kestrel, including access to the Docker
  socket. Handing it exported images instead would not change that without a
  sandbox. Install it from its official release, verify it, and use 0.72.0 or
  later.

## Parts

| Part | Status |
|---|---|
| Models, command line, test lab | planned |
| Docker and Trivy collectors | planned |
| Graph, rules, storage | planned |
| Terminal, JSON, SARIF and webhook output | planned |
| Kernel sensor and runtime alerts | planned |
| Dashboard | planned |
| Packaging, release files and docs | planned |

## First version and later

The first version covers one Docker host. Later: a Kubernetes collector, then an
AWS collector, and rules over network connections.

## Risks

- eBPF differs between kernels. The sensor needs Linux 5.8 or newer with BTF and
  cgroup v2, and says so when they are absent.
- Trivy's database changes daily, so vulnerability results are not fixed. Tests
  use recorded Trivy output.

## Fit with the other products

Kestrel stands alone. Its JSON and SARIF output and its webhook are the seams
another tool would read.
