# Operating Kestrel

Day to day there are three things to watch: that scans still run, that the
watcher is still up, and that the database is backed up if you care about its
history. See [deploy.md](deploy.md) for installation and
[configure.md](configure.md) for every setting.

## Health

| Check | Healthy looks like | If not |
|---|---|---|
| Scan ran recently | `taken_at` in `/api/findings` is younger than your interval | Look at the scan's log |
| Scan could judge everything | `"complete":true` | Read `warnings`; each one says what was not checked |
| Watcher is up | Log line `watching program starts (containers running: N, rules: N)` | Look at the watcher's log |
| Dashboard answers | `curl http://127.0.0.1:8080/api/findings` returns 200 | Look at the dashboard's log |

```sh
curl -s http://127.0.0.1:8080/api/findings | head -c 120
```

The watcher can be tested end to end. Start a shell in any container and an
`RT-001` alert should appear in the log, in the dashboard and in your chat
channel:

```sh
docker exec <container> sh -c true
```

## Logs

Messages go to standard error and alerts to standard output.

```sh
# systemd
journalctl -u kestrel-watch -u kestrel-scan -u kestrel-serve --since today

# Compose
docker compose logs --since 24h watch serve
```

## What the watcher counts

There is no metrics endpoint. The watcher prints a line beginning `so far:` every
10 seconds while its counters change, and one beginning `in total:` when it
stops. A counter that is zero is not printed.

| Counter | Meaning | What to do |
|---|---|---|
| repeat alerts suppressed | Same rule, container and file again within 10 s | Nothing |
| healthcheck starts not reported | A container's healthcheck runs a program a rule matches | Nothing, or change the healthcheck |
| alerts over the rate limit not reported | More than 20 a minute for one rule and container | Look at that container |
| kernel events lost | The host started programs faster than they were read | Note that alerts may be missing |
| rule matches in cgroups that could not be identified | A match Kestrel could not tie to a container | Check `--cgroupns=host` if Kestrel runs in a container |
| notifications dropped because a queue was full | The webhook is slower than the alerts | Check the webhook |
| notifications failed | The webhook refused or did not answer | Check the URL and the network |
| alerts not saved | The database could not be written | Check disk space and permissions |

## Upgrades

Scans, alerts and settings stay where they are. Back up the database first.

```sh
# Compose, from a clone of the repository
git pull
docker compose up -d --build
```

```sh
# systemd, with a new release archive unpacked in the current directory
sudo install -m 0755 kestrel /usr/local/bin/kestrel
sudo systemctl restart kestrel-watch kestrel-serve
```

The database carries a schema version. A build that is older than the database
refuses it rather than guess.

## Backing up Kestrel's own state

All state is one SQLite database: the last 20 scans and up to 100,000 alerts. It
holds names of containers, images, paths and variables, so treat a copy as
sensitive. Trivy's cache does not need a backup; it is downloaded again.

With systemd:

```sh
sudo systemctl stop kestrel-scan.timer kestrel-scan kestrel-watch kestrel-serve
sudo sh -c 'umask 077; tar -C /var/lib/kestrel -czf /root/kestrel-backup.tar.gz .'
sudo systemctl start kestrel-scan.timer kestrel-watch kestrel-serve
```

With Compose, from the repository directory:

```sh
docker compose stop
docker run --rm -v kestrel_data:/data:ro -v "$PWD":/backup alpine \
  sh -c 'umask 077; tar -C /data -czf /backup/kestrel-data.tar.gz .'
docker compose start
```

Runtime alerts are not collected while the watcher is stopped.

## Restore drill

A backup counts once you have opened it. Restore it beside the live database and
read it back.

With systemd:

```sh
sudo mkdir -m 700 /root/kestrel-drill
sudo tar -C /root/kestrel-drill -xzf /root/kestrel-backup.tar.gz
sudo kestrel serve --db /root/kestrel-drill/kestrel.db --port 8099
# in another terminal
curl -s http://127.0.0.1:8099/api/findings | head -c 120
```

With Compose:

```sh
docker volume create kestrel-drill
docker run --rm -v kestrel-drill:/data -v "$PWD":/backup:ro alpine \
  tar -C /data -xzf /backup/kestrel-data.tar.gz
docker run -d --name kestrel-drill -v kestrel-drill:/data \
  -p 127.0.0.1:8099:8080 kestrel:local serve --addr 0.0.0.0
curl -s http://127.0.0.1:8099/api/findings | head -c 120
docker rm -f kestrel-drill
docker volume rm kestrel-drill
```

To restore for real, stop Kestrel, move the old `kestrel.db`, `kestrel.db-wal`
and `kestrel.db-shm` away, unpack the backup into the same directory and start it
again. The files must belong to the user Kestrel runs as.

## Common failures

| Message | Cause and fix |
|---|---|
| `docker: cannot reach /var/run/docker.sock (is Docker running, and may this user open the socket?)` | Start Docker, or run as a user who may open the socket |
| `docker: only unix:// addresses are supported` | `DOCKER_HOST` points to `tcp://` or `ssh://`. Run Kestrel on the Docker host |
| `vulnerabilities were not checked: Trivy was not found` | Install Trivy on `PATH` or give `--trivy`. The container image already has it |
| `vulnerabilities of <name> are unknown: ...` | Trivy failed. The end of the message is its reason: often no network for the first database download, or a full disk |
| `... is past end of life and its newer advisories are not published` | The image's operating system is no longer maintained. Rebuild on a current base |
| `watch needs root, or the CAP_BPF and CAP_PERFMON capabilities; try sudo` | Run the watcher with those rights |
| `watch needs cgroup v2 mounted on /sys/fs/cgroup` | The host uses cgroup v1, which is not supported |
| `watch needs a kernel with BTF (/sys/kernel/btf/vmlinux), Linux 5.8 or newer` | The kernel is too old or built without BTF |
| `watch: cannot attach to sched_process_exec (is tracefs mounted? ...)` | `sudo mount -t tracefs nodev /sys/kernel/tracing` |
| `... start it with --cgroupns=host` | Kestrel runs in a container that cannot see the host's cgroups |
| `there is no scan yet, so alerts carry no blast radius; run kestrel scan` | Run a scan with the same `--db` |
| `host not allowed; start kestrel serve with --allow-host to add it` | You browsed by another name. Add `--allow-host <name>` |
| `... bind: address already in use` | Another program has the port. Use `--port` |
| `<path> belongs to another user` | Run Kestrel as the database's owner, or use another `--db` |
| `the database has schema version N, newer than the 1 this build knows` | Upgrade Kestrel |
| `not a Kestrel database` | `--db` points to some other SQLite file |
