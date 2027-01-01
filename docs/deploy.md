# Deploying Kestrel

Kestrel is one program. Where you run it depends on what you want it to look at.

| You want to look at | Run it | Section |
|---|---|---|
| The containers of a Docker host, and what they do | on that host | [Docker Compose](#option-1-docker-compose), [systemd](#option-2-binary-and-systemd) |
| A Linux machine or a code directory | where the files are | [Machines and code](#machines-and-code) |
| AWS, Azure, Google Cloud | on any machine that holds a read-only login | [Cloud accounts](#cloud-accounts) |
| A Kubernetes cluster | from outside with a kubeconfig; admission inside it | [Kubernetes](#kubernetes) |
| All of it in one place | a hub the others report to | [A hub](#a-hub) |

There is no vendor service behind it. What was tried against what is in
[coverage.md](coverage.md): **the three cloud scans have never been run against a
real account.**

![One host running the scan on a timer, the watcher always on, and the dashboard on loopback](diagrams/deployment.png)

## Requirements

| Part | Needs |
|---|---|
| `scan` (Docker) | Docker Engine on a Unix socket; [Trivy](https://github.com/aquasecurity/trivy) |
| `scan image`, `host`, `code` | Trivy; `code` uses git for remote Terraform modules |
| `scan kubernetes` | A kubeconfig or service account with the role `kestrel permissions kubernetes` prints; Trivy and access to the registries for image vulnerabilities |
| `scan aws`, `azure`, `gcp` | A login with the role `kestrel permissions` prints; outgoing HTTPS to the provider; Trivy for image vulnerabilities |
| `watch` (programs) | Linux 5.8 or newer with BTF, cgroup v2, tracefs; root or `CAP_BPF` and `CAP_PERFMON`; `--kill` needs more, see [runtime](coverage/runtime.md#killing-a-process) |
| `watch` (audit logs) | Permission to read the log; for Kubernetes, the API server's audit log file |
| `serve` | A database file |

The sensor has been tested on arm64 with a 7.0 kernel only. Trivy 0.77.0 is the
version the container image ships and the collectors were tested with.

Whoever can open the Docker socket controls the host, and a cloud login that can
read everything is worth protecting. Install Kestrel with the same care as any
other administration tool.

## Sizing

One Docker host, measured with version 0.1.0 on an arm64 laptop running Docker
Desktop (Linux 7.0 kernel), with three containers from two images. Not measured
again since.

| What | Measured |
|---|---|
| Watcher, idle | about 23 MiB of memory |
| Dashboard | about 22 MiB of memory |
| Scan with Trivy's databases already there | 0.6 s; largest process 133 MiB |
| First scan, empty cache | 7 to 7.5 minutes over two runs, mostly downloading |
| Trivy's cache | 3.4 GB |
| Database after a few scans | under 1 MB |

Leave at least 5 GB free for the cache and the database.

Large environments cost more in judging than in reading. Measured on made-up
data, on a laptop:

| What | Measured |
|---|---|
| 2,500 workloads with 200 vulnerabilities each | 6 s, 320 MB |
| 2,000 workloads with 2,000 vulnerabilities each | 12 s, about 630 MB |
| 1,000 AWS roles with ordinary policies and permission boundaries | about 4 to 14 s |
| 1,000 AWS roles that may all assume each other | about 28 s, 1.3 GiB |

## Option 1: Docker Compose

For a Docker host.

```sh
git clone https://github.com/Vasant18/Kestrel.git
cd Kestrel
docker compose up -d --build
docker compose run --rm scan
```

This starts the dashboard on `127.0.0.1:8080` and the watcher, which runs
privileged with the host's cgroup view because it loads a kernel program. To post
to a chat channel, put the URL in a `.env` file beside `docker-compose.yml`:

```sh
umask 077
echo 'KESTREL_WEBHOOK=https://hooks.slack.com/services/...' > .env
docker compose up -d
```

Compose does not run scans on a schedule. Add one to the host's cron, for example
every six hours:

```
17 */6 * * * cd /opt/Kestrel && docker compose run --rm -T scan
```

The Compose file passes no hub address or token. For a host that reports to a
hub, use systemd.

## Option 2: binary and systemd

Build the release archives (Go 1.27 or newer), or take one that was built for
you. `make dist` empties `dist/` first.

```sh
make dist
```

On the host, install [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
so that `trivy` is on `PATH`, then from the repository directory with the archive
in `dist/`:

```sh
mkdir kestrel-release
tar -xzf dist/kestrel-*-linux-amd64.tar.gz -C kestrel-release
sudo install -m 0755 kestrel-release/kestrel /usr/local/bin/kestrel
sudo install -d -m 0700 /etc/kestrel
sudo install -m 0600 examples/kestrel.env /etc/kestrel/kestrel.env
sudo install -m 0644 examples/systemd/kestrel-* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kestrel-watch kestrel-serve kestrel-scan.timer
sudo systemctl start kestrel-scan
```

Use the `arm64` archive on an arm64 host. To set a webhook, edit
`/etc/kestrel/kestrel.env` and restart `kestrel-watch`.

The units, from `examples/systemd/`:

| Unit | What it does |
|---|---|
| `kestrel-scan.service` | One scan of the containers. Exit 1 (findings) and 3 (incomplete) are not unit failures |
| `kestrel-scan.timer` | Starts it 5 minutes after boot, then every 6 hours |
| `kestrel-watch.service` | The watcher, restarted if it fails |
| `kestrel-serve.service` | The dashboard on loopback, with no capabilities and a read-only system |

`systemctl status kestrel-scan` shows `status=1` when there are findings. The
unit still succeeded.

## Machines and code

```sh
sudo kestrel scan host --db /var/lib/kestrel/kestrel.db
kestrel scan code /path/to/repository --db kestrel.db
```

Run the host scan as root, so that it can read the package lists. Scanning code
can make Trivy download remote Terraform modules from hosts the code names: scan
code you do not trust where outgoing traffic is blocked. See
[images, hosts and code](coverage/images-hosts-code.md).

The shipped units scan containers only. Add a cron line or a unit of your own for
the other sources.

## Cloud accounts

One small machine is enough. It needs no access into your network, only to the
provider's API, and to your image registries if you want image vulnerabilities.

1. Print the role, read it, and create it in the cloud account:

   ```sh
   kestrel permissions aws > kestrel-policy.json
   kestrel permissions azure > kestrel-role.json
   kestrel permissions gcp > kestrel-role.yaml
   ```

2. Give the machine a login that has that role and nothing else. The ways to sign
   in are listed for [AWS](coverage/aws.md#sign-in),
   [Azure](coverage/azure.md#sign-in) and [Google Cloud](coverage/gcp.md#sign-in).
   Prefer the identity of the machine to a stored key.

3. Scan on a schedule, into the same database so that paths can cross sources:

   ```
   17 */6 * * * /usr/local/bin/kestrel scan aws --db /var/lib/kestrel/kestrel.db
   ```

4. Optionally, follow the audit log: `kestrel watch aws --db
   /var/lib/kestrel/kestrel.db`. It runs until stopped; one for each account,
   subscription or project.

These commands were checked against the program, not against a real cloud
account.

## Kubernetes

**Posture.** Create the role, bind it to a service account or user, and scan from
a machine with a kubeconfig for it:

```sh
kestrel permissions kubernetes > kestrel-read.yaml
kestrel scan kubernetes --db kestrel.db
```

Kestrel ships no manifest that runs the scan inside a cluster.

**Admission.** The webhook judges objects as they are created. There is no
published image, so build one (`make docker`), push it to a registry the cluster
can pull from, and:

```sh
kestrel admission --manifest --image registry.example.com/kestrel:dev > kestrel-admission.yaml
kubectl apply -f kestrel-admission.yaml
```

The file holds the webhook's private key: keep it as a secret. It starts in
`warn` mode with `failurePolicy: Ignore`, so a webhook that is down or too slow
lets objects through. Read [admission](coverage/kubernetes.md#admission) before
you use `--mode deny`. The certificate lasts a year and is not renewed by itself.

**Audit log.** `kestrel watch kubernetes --audit-log FILE` needs the API server's
audit log as a file, or on standard input with `-`. A managed cluster does not
give you that file directly.

## A hub

A hub keeps several hosts, accounts and clusters in one place, with sign-in. The
full setup, TLS and limits are in [Running a hub](hub.md).

```sh
kestrel user add alice --admin --db /var/lib/kestrel/hub.db
kestrel token create --workspace default --source docker:4c1b… --db /var/lib/kestrel/hub.db
kestrel serve --hub --db /var/lib/kestrel/hub.db
```

A token is for one source. Run the scan once without `--hub` to see the source's
name in brackets. On a host that uses systemd, put `KESTREL_HUB_TOKEN` in
`/etc/kestrel/kestrel.env` and add `--hub https://hub.example.com` to the
`ExecStart` line of the scan and watch units.

## Reaching the dashboard

Without `--hub` the dashboard has no login. Leave it on loopback and tunnel to it
from your own machine:

```sh
ssh -L 8080:127.0.0.1:8080 admin@docker-host
```

Then open <http://127.0.0.1:8080>.

To let people reach it over the network, run it as a hub, which has users and
requires TLS.

## An example: a company of 50

One person looks after IT. There are two Docker hosts (Linux virtual machines)
and one AWS account.

1. A third small virtual machine runs the hub, behind a proxy that serves TLS
   ([TLS](hub.md#tls)).
2. Each Docker host is installed with systemd and reports to the hub with its own
   token.
3. The hub machine also scans the AWS account every six hours from cron, with a
   role made from `kestrel permissions aws`, and pushes with a token for
   `aws:ACCOUNT_ID`.
4. `KESTREL_WEBHOOK` on all three points at one Slack channel.
5. When a message arrives, the IT person signs in to the hub and reads the path:
   it names the exposed port or resource, what is behind it and why. They close
   it, then run the scan again.
6. Once a quarter: run the [restore drill](operate.md#restore-drill), and
   `docker exec <container> sh -c true` on each host to see that an alert still
   arrives.

Because the AWS scan has not been run against a real account, compare its first
results with what you know about the account before you rely on them.

## Removing it

```sh
# Compose (the profile is needed to remove Trivy's cache too)
docker compose --profile scan down -v

# systemd
sudo systemctl disable --now kestrel-watch kestrel-serve kestrel-scan.timer
sudo rm /etc/systemd/system/kestrel-* /usr/local/bin/kestrel
sudo rm -r /etc/kestrel /var/lib/kestrel /var/cache/kestrel

# Kubernetes admission
kubectl delete -f kestrel-admission.yaml
```

In the cloud accounts, delete the role and the login you made for it.
