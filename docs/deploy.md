# Deploying Kestrel

Kestrel runs on the Docker host it looks after. There is no agent to register, no
central server and no account.

![One host running the scan on a timer, the watcher always on, and the dashboard on loopback](diagrams/deployment.png)

## Requirements

| Part | Needs |
|---|---|
| `scan` | Docker Engine reachable on a Unix socket; Trivy (built into the container image) |
| `watch` | Linux 5.8 or newer with BTF, cgroup v2, tracefs; root or `CAP_BPF` and `CAP_PERFMON` |
| `serve` | A readable database; nothing else |

`watch` has been tested on arm64 with a 7.0 kernel only. Trivy 0.77.0 is the
version the container image ships.

Whoever can open the Docker socket controls the host. Install Kestrel with the
same care as any other administration tool.

## Sizing

Measured on an arm64 laptop running Docker Desktop (Linux 7.0 kernel), with three
containers from two images:

| What | Measured |
|---|---|
| Watcher, idle | about 23 MiB of memory |
| Dashboard | about 22 MiB of memory |
| Scan with Trivy's databases already there | 0.6 s; largest process 133 MiB |
| First scan, empty cache | 7 to 7.5 minutes over two runs, mostly downloading |
| Trivy's cache | 3.4 GB |
| Database after a few scans | under 1 MB |

A host with many large images takes longer on the first scan of each image and
needs more room. Leave at least 5 GB free for the cache and the database.

## Option 1: Docker Compose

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

## Option 2: binary and systemd

Build the release archives (Go 1.27 or newer), or take one that was built for
you:

```sh
make dist VERSION=v0.1.0
```

On the host, install [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
so that `trivy` is on `PATH`, then from the repository directory with the archive
in `dist/`:

```sh
mkdir kestrel-release
tar -xzf dist/kestrel-v0.1.0-linux-amd64.tar.gz -C kestrel-release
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
| `kestrel-scan.service` | One scan. Exit 1 (findings) and 3 (incomplete) are not unit failures |
| `kestrel-scan.timer` | Starts it 5 minutes after boot, then every 6 hours |
| `kestrel-watch.service` | The watcher, restarted if it fails |
| `kestrel-serve.service` | The dashboard on loopback, with no capabilities and a read-only system |

`systemctl status kestrel-scan` shows `status=1` when there are findings. The
unit still succeeded.

The watcher's unit is the part to look at before you install it:

```ini
[Unit]
Description=Kestrel runtime sensor
After=docker.service
Wants=docker.service

[Service]
EnvironmentFile=-/etc/kestrel/kestrel.env
ExecStart=/usr/local/bin/kestrel watch --db /var/lib/kestrel/kestrel.db
StateDirectory=kestrel
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## Reaching the dashboard

The dashboard has no login and no TLS. Leave it on loopback and tunnel to it from
your own machine:

```sh
ssh -L 8080:127.0.0.1:8080 admin@docker-host
```

Then open <http://127.0.0.1:8080>.

If it has to sit behind a reverse proxy, the proxy must add the login and TLS,
and Kestrel needs `--allow-host` with the name the proxy sends.

## Topologies

| Shape | How |
|---|---|
| One host | Compose or systemd, as above |
| Several hosts | Install on each. Point every webhook at one channel; each host keeps its own database and dashboard |
| Scan only, no kernel program | Run `kestrel scan` on a timer and leave the watcher out |
| Workstation check | `kestrel scan` against the local Docker socket, once |

## An example: a company of 50 with two Docker hosts

One person looks after IT. Both hosts are Linux virtual machines running a
handful of containers each.

1. Install with systemd on both hosts.
2. Set `KESTREL_WEBHOOK` on both to one Slack channel.
3. Keep the default six hour timer and the built-in rules.
4. When a message arrives, tunnel to that host's dashboard and read the path: it
   names the port, the container and the reason. Close the port, remove the
   mount or rebuild the image, then run `sudo systemctl start kestrel-scan`.
5. Once a quarter, run the [restore drill](operate.md#restore-drill) and
   `docker exec <container> sh -c true` to see that an alert still arrives.

Kestrel itself costs nothing to run beyond about 50 MiB of memory for the two
long-running processes and the disk for Trivy's cache.

## Removing it

```sh
# Compose (the profile is needed to remove Trivy's cache too)
docker compose --profile scan down -v

# systemd
sudo systemctl disable --now kestrel-watch kestrel-serve kestrel-scan.timer
sudo rm /etc/systemd/system/kestrel-* /usr/local/bin/kestrel
sudo rm -r /etc/kestrel /var/lib/kestrel /var/cache/kestrel
```
