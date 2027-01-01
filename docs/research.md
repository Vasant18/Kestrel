# Kestrel research note

Sources 1 to 52 were read on 2026-12-29, sources 53 to 58 on 2026-12-31. Numbers like [4] point to the list at the
end. Claims about open-source tools come from their own docs and repository pages. "Vendor claim" means commercial
product material that we did not test. We installed and ran none of the other tools except Trivy, which Kestrel runs.
No social posts are used.

## Main conclusions

- Joining cloud posture, vulnerabilities, identity and runtime is not new. Commercial products and several
  open-source projects do it or parts of it [12][18][21][29][31][53][56].
- Kestrel's room is a small team that wants that joined view from one program, with read-only access and no graph
  database, queue or console cluster to run.
- Kestrel is far narrower and far less proven than a commercial platform. Its three cloud scans have never run
  against a real account.
- The name collides with an open-source security graph tool also called Kestrel [33].
- Trivy is a dependency that must be pinned, checked and confined. It is not just a subprocess.

## Kestrel next to Wiz

Wiz is the commercial product Kestrel is most often measured against. Everything in the middle column is a vendor
claim; their pages carry no publication date. The right column is what Kestrel does, and
[coverage.md](coverage.md) says what each part was tried against.

| Area | Wiz says (vendor claim) | Kestrel |
|---|---|---|
| Agentless cloud posture | Posture and risk ranking across cloud and AI [53]; 2,800+ misconfiguration rules [54] | AWS, Azure, Google Cloud over their APIs. 335 built-in rules of all kinds. The two counts are not measured the same way |
| One graph, attack paths | A graph linking code, cloud, identity, data and AI; ranks toxic combinations [53] | One graph over the sources it scanned; fixed path rules |
| Kubernetes | Posture, compliance and an admission controller that blocks risky resources and images [29] | Posture, and a webhook that warns or refuses by object settings. It does not scan an image at admission |
| Identity | Entitlement analysis with least-privilege suggestions [54] | Works out what identities can reach. No least-privilege suggestions |
| Sensitive data | Finds sensitive data and routes to it [54] | Samples the start of some stored objects when asked |
| Vulnerabilities | Agentless, across VMs, serverless, containers and appliances [54] | Through Trivy: images, Linux hosts, code; for machines in the cloud only existing AWS snapshots. No function code |
| Code and registries | Code, pipelines, registries; IaC with 1,000+ rules [53][54] | Directories of code, images of running workloads and images you name. No pipeline or registry inventory |
| Runtime | Sensor with detection and blocking [55] | eBPF sensor for program starts, files and connections; can kill a process |
| Cloud detection | Sensor plus cloud and SaaS telemetry [53] | Rules on cloud and Kubernetes audit logs |
| AI | AI posture and live attack response [54] | Posture of managed AI services. No attack response |
| Compliance | Built-in and custom frameworks [55] | Eight built-in frameworks |
| Response | Containment and automated remediation [55] | Kill a process, refuse an object. No remediation |
| Access and integrations | Projects with role-based access; many integrations [53][55] | Workspaces with admin and viewer; webhook, JSON, CSV, SARIF |
| Also sold | Attack surface, code security, supply chain, SaaS posture, base images, AI agents [55] | None of these |

We could not verify Wiz sensor support for a plain Docker host outside a cloud account; its docs returned an error.
Wiz pricing is by quote [30]. Sysdig also claims a cloud attack graph with runtime-based priority, quote-priced
[31][32][39].

## Open-source tools that overlap

| Project (licence) | Already does | Latest release |
|---|---|---|
| Prowler (Apache-2.0) [56] | Multi-cloud and Kubernetes checks, many compliance mappings, AWS attack paths using Cartography | 5.55.0, 2026-12 |
| Cartography (Apache-2.0) [56] | Cloud, Kubernetes, identity and SaaS asset graph in Neo4j, with exposure and access queries | 0.146.0, 2026-12 |
| ThreatMapper (Apache-2.0) [12] | Vulnerabilities, secrets, cloud compliance, attack-path graph; console plus sensors | v2.5.8, 2026-03 |
| Kubescape (Apache-2.0) [18] | Kubernetes posture, image CVEs through Grype, admission policies, runtime | v4.0.23, 2026-12 |
| Trivy Operator (Apache-2.0) [56] | In-cluster vulnerability, configuration, secret, RBAC, compliance and SBOM reports | v0.37.0, 2026-12 |
| CloudSploit (GPL-3.0) [56] | Cloud configuration scans with some compliance filters | v3.9.0, 2024-09; commits still active |
| Steampipe and Powerpipe (AGPL-3.0) [56] | SQL over live cloud APIs; benchmarks and dashboards in Powerpipe | v2.6.0 and v1.9.4, 2026-12 |
| Fix Inventory (Apache-2.0) [56] | Agentless multi-cloud and Kubernetes inventory graph with compliance checks | 4.2.0, 2024-12 |

Someone who needs the widest set of cloud checks and compliance mappings should look at Prowler first. We did not
compare rule coverage one by one.

## Runtime and Docker host tools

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

Notes on recency:

- Tracee and KubeHound have had no release for over 13 months. Both repositories were pushed to in December
  2026 [13][19].
- docker-bench-security has had no release for three years. It is not archived [24].

Two small projects also do Docker attack paths. DockWatch analyses Compose files and uses Trivy; we saw no runtime
sensor [34]. AttackLens is early-stage, covers hosts and Docker, and can probe exposure from another machine [35].

## Where Kestrel differs

- One program and a SQLite file. Docker hosts, machines, Kubernetes, three clouds, code and images go into the same
  graph, and runtime alerts say what the container can reach.
- It asks only for read access to cloud accounts, and refuses to send an operation that is not on its read list.
- It needs no console: one host works alone, and several can report to a hub that is the same program.
- Do not claim "first" or "only". We searched only GitHub and the tools above.
- Do not claim that alerts tagged with exposure are unique. Falco can print privileged and mount fields, though not
  ports or CVEs [7].

## Where Kestrel is clearly weaker

| Area | Weakness |
|---|---|
| Proof | New code. The cloud scans have never run against a real account; Kubernetes only against k3s |
| Breadth | A fixed list of services in each cloud. No community rule set |
| Runtime | Program arguments are not read. Links and other mounts escape path rules. `io_uring` is not seen. Tested on arm64 only. A kill comes after the action has begun |
| Vulnerabilities | Only what Trivy finds. No disks beyond existing AWS snapshots, no Windows, no function code |
| Identity | Azure and Google Cloud group members are not known. Organisation policies are not read |
| Exposure | Worked out from configuration. Nothing is probed; AttackLens can probe [35] |
| Response | No remediation and no network blocking, which Tetragon and NeuVector offer [9][21] |
| Scale | The hub is one process with one database, and judging a large environment needs memory |
| Self-contained | Needs Trivy and its database, so "one binary" is only partly true [2][3] |

## Compliance catalogues

The CIS control ids in Kestrel are those of the Prowler project's files [57]; newer versions of some of these
benchmarks exist than the ones listed. They were not compared with the CIS documents, and no text of any framework is
copied. CIS's terms restrict claims of conformance and commercial use of its material [58]. Whether using its ids
with our own wording needs a CIS membership has not been confirmed, and should be asked before selling anything
built on them.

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

- The bad v0.69.4 came out of the project's own release pipeline [36]. A valid signature or a checksum file from the
  same release does not prove a release is clean.
- Immutable releases were already on [36]. They stop a release from changing. They do not stop a new bad one.

On 2026-12-29 v0.77.0 was the latest release, marked immutable [1], and releases ship sigstore bundles [37]. Later
Trivy advisories also set a floor:

| Advisory | Problem | Fixed in |
|---|---|---|
| GHSA-mcj4-mphf-j9ff | A hostile database or bundle repository can write files on the host | 0.71.1 [38] |
| GHSA-q3fv-x8vg-qqm4 | A crafted chart archive can exhaust memory (misconfiguration scans) | 0.71.0 [40] |
| GHSA-8rc5-4fr6-64pw | A malicious plugin can write outside its directory | 0.72.0 [41] |

## How Kestrel consumes Trivy

| Recommendation | In Kestrel |
|---|---|
| Pin v0.77.0 and commit its SHA-256 | Done in the container image and the lab |
| When raising the pin, verify the sigstore bundle and let the release age [37] | A release step for a person; nothing enforces it |
| Pin base images by digest; avoid `trivy-action` and `setup-trivy` [36] | Neither action is used. Base images are pinned by tag only |
| Refuse an installed Trivy with a malicious hash or an old version | Not done. A Trivy the user installed is theirs to verify |
| Keep the Docker socket from Trivy by exporting images [42] | Not done. Trivy reads images through the Docker engine |
| Run Trivy as an unprivileged user | Not done. It runs as Kestrel's user |
| Clean environment and empty working directory [38] | Done |
| Pass `--disable-telemetry` and `--skip-version-check` [43] | Done |
| Record the date of the vulnerability database in each scan | Not done |

The database comes from `mirror.gcr.io/aquasec`, then `ghcr.io/aquasecurity` [3]. We did not check whether Trivy
verifies a database signature.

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

This note recommended a rename before the first public release. The project was published as Kestrel anyway, so the
clash stands. We did not search trademark registers or domain availability. We found no Homebrew formula or RubyGems
gem named `kestrel` [52].

## Sources

| # | URL |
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
| 53 | <https://www.wiz.io/platform> , <https://www.wiz.io/platform/wiz-cloud> , <https://www.wiz.io/platform/wiz-code> , <https://www.wiz.io/platform/wiz-defend> |
| 54 | <https://www.wiz.io/solutions/cspm> , <https://www.wiz.io/solutions/ciem> , <https://www.wiz.io/solutions/dspm> , <https://www.wiz.io/solutions/vulnerability-management> , <https://www.wiz.io/solutions/iac> , <https://www.wiz.io/solutions/ai-spm> |
| 55 | <https://www.wiz.io/solutions/runtime-sensor> , <https://www.wiz.io/solutions/compliance> , <https://www.wiz.io/solutions/agentic-remediation> , <https://www.wiz.io/integrations> , <https://www.wiz.io/solutions/asm> , <https://www.wiz.io/solutions/sast> , <https://www.wiz.io/solutions/supply-chain-security> , <https://www.wiz.io/solutions/saas-security> , <https://www.wiz.io/solutions/wizos> , <https://www.wiz.io/solutions/red-agent> |
| 56 | <https://github.com/prowler-cloud/prowler> , <https://github.com/cartography-cncf/cartography> , <https://github.com/aquasecurity/trivy-operator> , <https://github.com/aquasecurity/cloudsploit> , <https://github.com/turbot/steampipe> , <https://github.com/turbot/powerpipe> , <https://github.com/someengineering/fixinventory> |
| 57 | <https://github.com/prowler-cloud/prowler/tree/master/prowler/compliance> |
| 58 | <https://www.cisecurity.org/terms-of-use-for-non-member-cis-products> |
