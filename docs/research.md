# Kestrel research note

All sources were read on 2026-12-29. Numbers like [4] point to the source list at the end. Claims about open-source tools come from
their own docs. "Vendor claim" means commercial product material that we did not test. We installed and ran none of these tools.
No social posts are used. Repository archive and push dates come from `https://api.github.com/repos/<owner>/<name>`.

## Main conclusions

- Joining posture, CVEs and runtime is not new. Several products do it [12][18][21][29][31].
- Kestrel's room is one Docker host with no console to run.
- The name collides with an open-source security graph tool also called Kestrel [33].
- Trivy is a dependency that must be pinned, checked and confined. It is not just a subprocess.

## Prior art

| Tool | Latest release | Does well | Needs | Posture and runtime together? |
|---|---|---|---|---|
| Trivy | v0.77.0, 2026-12-01 [1] | CVEs, misconfiguration, secrets in images, files, repos, VMs, Kubernetes [2] | One binary and a downloaded database [2][3] | No runtime detection described [2] |
| Falco | 0.45.2, 2026-10-29 [4] | Rule-based runtime detection [5] | Privileged or capability-limited agent, BTF, usually kernel 5.8+ [5][6] | Runtime only. Events can carry `container.privileged` and `container.mounts` [7] |
| Tetragon | v1.8.0, 2026-10-30 [8] | Process, file and network events, enforcement [9] | Privileged container, host BTF [10] | Runtime only. Outside Kubernetes we saw only a container ID documented [11] |
| Tracee | v0.24.1, 2025-11-19 [13] | Runtime detections and forensics, container enrichment [14] | Privileged container, runtime socket [14] | Runtime only |
| ThreatMapper | v2.5.8, 2026-03-07 [15] | CVEs, secrets, compliance, ThreatGraph risk ranking [12] | Console (8 cores, 16 GB, 200 GB disk) plus sensors [16] | Yes, per project [12] |
| Kubescape | v4.0.23, 2026-12-17 [17] | Kubernetes posture, image scans, eBPF detection [18] | CLI for files, operator in a cluster for runtime [18] | Yes, for Kubernetes [18]. No Docker host mode described |
| KubeHound | v1.6.7, 2025-11-14 [19] | Attack-path graph for Kubernetes [20] | Docker Compose, graph database [20] | No runtime. Kubernetes only [20] |
| NeuVector | v5.7.0, 2026-11-20 [22] | Scanning, runtime protection, container firewall [21] | Manager, controller, enforcer, scanner [21] | Yes. All-in-one on plain Docker is deprecated since 5.5.0 [23] |
| docker-bench-security | v1.6.1, 2023-12-20 [24] | CIS Docker checks [25] | Script or privileged container [25] | No runtime |
| Wazuh | v5.0.0, 2026-12-15 [26] | Agents, vulnerability detection, Docker events [27] | Central server: 4 vCPU, 8 GB, 120 GB for up to 25 agents [28] | Has both kinds of data [27]. We did not check whether it correlates them |
| Wiz (commercial) | Not checked | Security graph, attack paths, agentless scans including standalone containers on VMs, runtime sensor. Vendor claim [29] | Vendor platform, quote-based pricing [30] | Yes. Vendor claim [29] |
| Sysdig (commercial) | Not checked | Cloud attack graph, runtime-based prioritisation. Vendor claim [31] | Host Shield on a Linux host, no orchestrator needed [32], quote-based pricing [39] | Yes. Vendor claim [31] |

Notes on recency:

- Tracee and KubeHound have had no release for over 13 months. Both repositories were pushed to in December 2026 [13][19].
- docker-bench-security has had no release for three years. It is not archived [24].
- We could not verify Wiz sensor support for a plain Docker host outside a cloud account. Its docs returned an error.

Two small projects also do Docker attack paths. DockWatch analyses Compose files and uses Trivy; we saw no runtime sensor [34].
AttackLens is early-stage, covers hosts and Docker, and can probe exposure from another machine [35].

## Where Kestrel differs

The honest pitch:

> One binary on one Docker host. It says which running containers are both reachable and dangerous,
> and tags each new process with that answer. There is no console, cluster or account.

- Falco, Tetragon and Tracee see more at runtime. Their docs that we read do not join events to image CVEs [5][9][14].
- ThreatMapper and Wazuh join more data but need a server [16][28].
- Do not claim "first" or "only". We searched only GitHub and the tools above.
- Do not claim exposure-tagged alerts are unique. Falco can print privileged and mount fields, though not ports or CVEs [7].

## Where Kestrel is clearly weaker

| Area | Weakness |
|---|---|
| Runtime coverage | Program starts only. No file, network or syscall detection, unlike Falco, Tetragon, Tracee [5][9][14] |
| Response | No blocking. Tetragon and NeuVector can enforce [9][21] |
| Exposure | A published port is not proof of reachability. Firewalls and NAT are not modelled. AttackLens can probe [35] |
| Scope | Running containers on one host. No Kubernetes, cloud or identity |
| Fleets | A managed-service provider gets one dashboard per host. Wazuh is central [27] |
| Rules and maturity | New code, few rules, no community rule set |
| Self-contained | Needs Trivy and its database, so "one binary" is only partly true [2][3] |

## The Trivy compromise of March 2026

Advisory GHSA-69fq-xp46-6x23 (CVE-2026-33634, critical) [36]. An attacker used stolen credentials.

| What | Bad versions | Window (UTC, 2026) |
|---|---|---|
| Trivy binary and images | v0.69.4 | 03-19 18:22 to about 21:42 |
| Docker Hub images | 0.69.5, 0.69.6 | 03-22 15:43 to about 03-23 01:40 |
| `trivy-action` | tags before 0.35.0 | 03-19 about 17:43 to about 03-20 05:40 |
| `setup-trivy` | tags v0.2.0 to v0.2.6 | 03-19 about 17:43 to about 21:44 |

- The payload stole credentials. Anything it could reach must be treated as exposed [36].
- It followed an earlier breach where credential rotation was incomplete [36].
- Images pulled by digest were not affected [36].

What we infer from the advisory:

- The bad v0.69.4 came out of the project's own release pipeline [36]. A valid signature or a checksum file
  from the same release does not prove a release is clean.
- Immutable releases were already on [36]. They stop a release from changing. They do not stop a new bad one.

Current state: v0.77.0 is the latest release, marked immutable [1], and releases ship sigstore bundles [37].
We did not download or verify any Trivy binary. Later Trivy advisories also set a floor:

| Advisory | Problem | Fixed in |
|---|---|---|
| GHSA-mcj4-mphf-j9ff | A hostile database or bundle repository can write files on the host | 0.71.1 [38] |
| GHSA-q3fv-x8vg-qqm4 | A crafted chart archive can exhaust memory (misconfiguration scans) | 0.71.0 [40] |
| GHSA-8rc5-4fr6-64pw | A malicious plugin can write outside its directory | 0.72.0 [41] |

## How Kestrel should consume Trivy

These are recommendations.

1. Pin v0.77.0. Commit the expected SHA-256 to this repository. Do not fetch it at install time.
2. When raising the pin, verify the sigstore bundle against the exact workflow and tag identity [37].
   Read the advisories, and let a new release age for some days.
3. Pin container images by digest. Do not use `trivy-action` or `setup-trivy`, or pin them by full commit SHA [36].
4. On a user's host, the installed Trivy is outside our pin. Use an absolute path. Hash the file before running it,
   even for a version check. Refuse the hashes and versions listed as malicious [36]. Require 0.72.0 or later.
5. Do not give Trivy the Docker socket. Have Kestrel export each image with a read request and run
   `trivy image --input` [42]. Test disk use, time and image store formats first.
6. Run Trivy as an unprivileged user, with a clean environment and working directory and no plugins.
   This keeps a stray setting from redirecting the database [38].
7. Pass `--disable-telemetry` and `--skip-version-check`. Both are needed to stop the call to Aqua's check service [43].
8. The database comes from `mirror.gcr.io/aquasec`, then `ghcr.io/aquasecurity` [3]. Record its date in each snapshot.
   If it is missing or stale, say so. Never report "clean". We did not check whether Trivy verifies a database signature.

## The name "Kestrel"

| Use | What it is | Clash risk |
|---|---|---|
| kestrel-security/kestrel, kestrelsecurity.io | Open-source SaaS security with an access graph, Apache-2.0, v0.5.4 on 2026-10-27 [33][44] | Severe |
| Kestrel Threat Hunting Language | Open Cybersecurity Alliance project, PyPI `kestrel-lang` [45] | High |
| Kestrel web server | The default web server of ASP.NET Core [46] | High for search |
| ssteelfactor-oss/Kestrel | Active Directory security scanner, single executable [47] | Medium |
| PyPI `kestrel` | Inference engine [48] | Package name taken |
| npm `kestrel` | Newsletter app client [49] | Package name taken |
| crates.io `kestrel` | Actuarial modelling crate [50] | Package name taken |
| twitter-archive/kestrel | Inactive message queue [51] | Low |

Recommendation: rename before the first public release. We did not search trademark registers or domain availability.
We found no Homebrew formula or RubyGems gem named `kestrel` [52].

## Sources

| # | URL (read 2026-12-29) |
|---|---|
| 1-3 | <https://api.github.com/repos/aquasecurity/trivy/releases?per_page=4> , <https://github.com/aquasecurity/trivy> , <https://trivy.dev/docs/latest/guide/configuration/db/> |
| 4-7 | <https://api.github.com/repos/falcosecurity/falco/releases?per_page=4> , <https://falco.org/docs/setup/container/> , <https://falco.org/docs/concepts/event-sources/kernel/> , <https://github.com/falcosecurity/plugins/blob/main/plugins/container/README.md> |
| 8-11 | <https://api.github.com/repos/cilium/tetragon/releases?per_page=4> , <https://github.com/cilium/tetragon> , <https://tetragon.io/docs/installation/container/> , <https://tetragon.io/docs/concepts/events/> |
| 12-14 | <https://github.com/deepfence/ThreatMapper> , <https://api.github.com/repos/aquasecurity/tracee/releases?per_page=4> , <https://aquasecurity.github.io/tracee/latest/docs/install/docker/> |
| 15-16 | <https://api.github.com/repos/deepfence/ThreatMapper/releases?per_page=4> , <https://github.com/deepfence/ThreatMapper/blob/main/docs/docs/console/requirements.md> |
| 17-20 | <https://api.github.com/repos/kubescape/kubescape/releases?per_page=4> , <https://github.com/kubescape/kubescape> , <https://api.github.com/repos/DataDog/KubeHound/releases?per_page=4> , <https://github.com/DataDog/KubeHound> |
| 21-23 | <https://github.com/neuvector/neuvector> , <https://api.github.com/repos/neuvector/neuvector/releases?per_page=4> , <https://open-docs.neuvector.com/basics/requirements> |
| 24-25 | <https://api.github.com/repos/docker/docker-bench-security/releases?per_page=4> , <https://github.com/docker/docker-bench-security> |
| 26-28 | <https://api.github.com/repos/wazuh/wazuh/releases/latest> , <https://documentation.wazuh.com/current/user-manual/capabilities/container-security/index.html> , <https://documentation.wazuh.com/current/quickstart.html> |
| 29-32 | <https://www.wiz.io/solutions/container-and-kubernetes-security> , <https://www.wiz.io/pricing> , <https://www.sysdig.com/products/platform> , <https://docs.sysdig.com/en/sysdig-secure/host-shield-linux/> |
| 33-35 | <https://github.com/kestrel-security/kestrel> , <https://github.com/MMoizSiddiqui/DockWatch> , <https://github.com/Gemukii/Attack-lens> |
| 36-38 | <https://github.com/advisories/GHSA-69fq-xp46-6x23> , <https://trivy.dev/docs/latest/getting-started/signature-verification/> , <https://github.com/advisories/GHSA-mcj4-mphf-j9ff> |
| 39-41 | <https://www.sysdig.com/pricing> , <https://github.com/advisories/GHSA-q3fv-x8vg-qqm4> , <https://github.com/advisories/GHSA-8rc5-4fr6-64pw> |
| 42-43 | <https://trivy.dev/docs/latest/guide/target/container_image/> , <https://trivy.dev/docs/latest/guide/configuration/others/> |
| 44-46 | <https://api.github.com/repos/kestrel-security/kestrel/releases?per_page=3> , <https://github.com/opencybersecurityalliance/kestrel-lang> , <https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel> |
| 47-49 | <https://github.com/ssteelfactor-oss/Kestrel> , <https://pypi.org/pypi/kestrel/json> , <https://registry.npmjs.org/kestrel> |
| 50-52 | <https://crates.io/api/v1/crates/kestrel> , <https://github.com/twitter-archive/kestrel> , <https://formulae.brew.sh/api/formula/kestrel.json> and <https://rubygems.org/api/v1/gems/kestrel.json> (both "not found") |
