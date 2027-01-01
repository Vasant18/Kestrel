# What Kestrel covers

An overview. Each page under [coverage/](coverage/) lists what is read, what is
judged and what is not.

## Sources

| Source | Command | Read | Tried against | Details |
|---|---|---|---|---|
| Docker containers and the machine's engine | `kestrel scan` | container settings, images and their vulnerabilities | a real Docker engine | [configure.md](configure.md) |
| Image | `kestrel scan image REF` | vulnerabilities, secrets in variables, the user it runs as | Trivy 0.77.0 | [images, hosts and code](coverage/images-hosts-code.md) |
| Linux machine | `kestrel scan host` | packages, SSH, sudo, updates, firewall units | Trivy 0.77.0; see the page for what was not tried on a real machine | [images, hosts and code](coverage/images-hosts-code.md) |
| Code directory | `kestrel scan code DIR` | dependencies, Terraform and other templates, secrets | Trivy 0.77.0 | [images, hosts and code](coverage/images-hosts-code.md) |
| Kubernetes | `kestrel scan kubernetes` | workloads, access rules, exposure, secrets by name | k3s 1.34 only, not EKS, AKS, GKE or OpenShift | [Kubernetes](coverage/kubernetes.md) |
| AWS account | `kestrel scan aws` | identities, network, storage, compute, databases, logging | a local test server and the moto emulator, **never a real account** | [AWS](coverage/aws.md) |
| Azure subscription | `kestrel scan azure` | the same kind of things | a local test server, **never a real account** | [Azure](coverage/azure.md) |
| Google Cloud project | `kestrel scan gcp` | the same kind of things | a local test server, **never a real project** | [Google Cloud](coverage/gcp.md) |

## What is done with it

| Capability | What it does | Tried against | Details |
|---|---|---|---|
| Posture rules | judges the settings of what was read | tests with prepared input, and the sources above | the source's page; `kestrel rules` lists every rule |
| Attack paths | follows links from the internet, a vulnerability or a leaked key to data and admin rights | prepared graphs | [architecture.md](architecture.md) |
| Sensitive data | with `--sample-data`, reads the start of some stored objects (AWS, Azure, Google Cloud) | local test servers and, for AWS, moto | [configure.md](configure.md) |
| Admission webhook | warns about or refuses risky Kubernetes objects as they are applied | k3s 1.34 | [Kubernetes](coverage/kubernetes.md#admission) |
| Runtime sensor | alerts on, and can kill, processes by program, connection, file or socket (Docker and Kubernetes containers) | arm64 with a 7.0 kernel; not x86-64 or 5.8; Kubernetes with test data only | [runtime](coverage/runtime.md) |
| Activity alerts | `kestrel watch aws`, `azure`, `gcp`, `kubernetes` judges audit log events | constructed events; the Kubernetes log of a k3s cluster | [activity](coverage/activity.md) |
| Compliance reports | shows what the rules found for each control of eight frameworks | tests with prepared input | [compliance](coverage/compliance.md) |
| Hub and dashboard | collects scans from several places, with users and workspaces | local runs; not behind a real TLS proxy | [hub](hub.md) |

## Reading the result

- A scan that could not read something is marked incomplete and says what. What
  was not read is unknown, not passing.
- A finding means a rule failed on what was read. No finding does not mean safe.
- A compliance report is not an audit.

## What Kestrel does not do

- No agentless disk scanning beyond AWS snapshots that already exist, and that
  has not been run against AWS.
- No reading of Azure or Google Cloud machine disks, and no Microsoft Entra or
  Google Workspace directory: who is in a group is not known there.
- No Windows machines, and no serverless function code.
- No reading of application source for coding mistakes.
- No scanning of SaaS products.
- No automatic fixing. It shows what to change.

[research.md](research.md) compares this with other products.
