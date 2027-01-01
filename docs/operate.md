# Operating Kestrel

Day to day there are three things to watch: that scans still run, that the
watchers are still up, and that the database is backed up if you care about its
history. See [deploy.md](deploy.md) for installation and
[configure.md](configure.md) for every setting.

## Health

| Check | Healthy looks like | If not |
|---|---|---|
| Each source was scanned recently | `taken_at` of each entry in `/api/sources` is younger than your interval, and `old` is `false` (it turns `true` after 7 days) | Look at that scan's log |
| Everything could be judged | `complete` is `true` in `/api/findings` | Read `warnings`; each one says what was not checked |
| Sensor is up | Log line `kestrel: watching program starts, ... (containers running: N, rules: N)` | Look at the watcher's log |
| Audit log watch is up | The process runs, and no repeated line ending `the next try is in 5m0s` | The line names what failed |
| Dashboard answers | `/api/findings` returns 200; on a hub, `/` returns 200 | Look at the dashboard's log |

```sh
curl -s http://127.0.0.1:8080/api/sources
kestrel findings --db /var/lib/kestrel/kestrel.db
```

`kestrel findings` exits 0, 1 (something is open) or 3 (incomplete), and 2 when it
could not work, so a script can use it.

A hub asks for a sign-in on every `/api/` route, so a monitor without one can
only check that `/` answers.

The sensor can be tested end to end. Start a shell in any container, and an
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

# admission webhook
kubectl -n kestrel-system logs deploy/kestrel-admission
```

There is no metrics endpoint.

## What the sensor counts

The sensor prints a line beginning `so far:` every 10 seconds while its counters
change, and one beginning `in total:` when it stops. A counter that is zero is not
printed.

| Counter | Meaning | What to do |
|---|---|---|
| repeat alerts suppressed | Same alert again within 10 s | Nothing |
| healthcheck starts not reported | A container's healthcheck runs a program a rule matches | Nothing, or change the healthcheck |
| alerts over the rate limit not reported | More than 20 a minute for one rule and container | Look at that container |
| kernel events lost | Events came faster than they were read | Note that alerts may be missing |
| paths or addresses the kernel could not read | A rule could not be checked for those events | Note that alerts may be missing |
| rule matches in cgroups that could not be identified | A match Kestrel could not tie to a container | Check `--cgroupns=host` if Kestrel runs in a container |
| notifications dropped because a queue was full | The webhook is slower than the alerts | Check the webhook |
| notifications failed | The webhook or hub refused or did not answer | Check the address and the network |
| alerts not saved | The database could not be written | Check disk space and permissions |
| processes killed | `--kill` stopped a process | Look at the alerts |
| processes that were to be killed and were not | `--kill` did not work | The alert says why |

## Watching audit logs

`kestrel watch aws|azure|gcp|kubernetes` keeps its place in the database, so after
a restart it goes on from there. Run it with the same `--db` every time. Alerts
that could not be delivered are kept (at most 500) and tried again, and may arrive
twice. With `--once`, for a timer of your own, the command fails while alerts are
still waiting. [Activity](coverage/activity.md) says what can be missed.

## Running a hub

Each source on the hub shows when it was last pushed and what went wrong with the
last push. A push that fails also makes `scan` on that host exit 2, with the scan
still saved on the host. Memory, disk and what happens when judging fails are in
[Running a hub](hub.md#memory-disk-and-failures).

## Upgrades

Back up first: a newer Kestrel changes the database of an earlier one when it
first opens it, and the earlier one does not open it afterwards.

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

Coming from version 0.1.0, the scans already saved show under the source
`before the upgrade` until the next scan of the Docker host takes their place.

A new version may bring new rules, so new findings can appear with nothing changed
on your side. For the admission webhook, build and push the new image, print the
manifest again and apply it; that also replaces its certificate.

## Backing up Kestrel's own state

All state is one SQLite database: the newest 5 scans of each source, 20
evaluations and up to 100,000 alerts for each workspace, the place reached in each
audit log and, on a hub, the users and the hashes of passwords and tokens. It also
holds names of containers, images, paths, variables and cloud resources. Treat a
copy as sensitive. Trivy's cache does not need a backup; it is downloaded again.

While Kestrel runs, with the `sqlite3` program:

```sh
umask 077
sqlite3 /var/lib/kestrel/kestrel.db ".backup '/root/kestrel.db.backup'"
```

Keep the `umask`: without it `sqlite3` writes a copy that other users of the
machine can read. For a hub, name `hub.db`.

Or stop everything and archive the directory. With systemd:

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

Runtime alerts are not collected while the sensor is stopped.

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

For a hub, check that the users are there with `kestrel user list --db COPY`.

To restore for real, stop Kestrel, move the old `.db`, `.db-wal` and `.db-shm`
files away, put the backup in place under the same name and start again. The files
must belong to the user Kestrel runs as.

## Common failures

### Scans

| Message | Cause and fix |
|---|---|
| `docker: cannot reach /var/run/docker.sock (is Docker running, and may this user open the socket?)` | Start Docker, or run as a user who may open the socket |
| `docker: only unix:// addresses are supported` | `DOCKER_HOST` points to `tcp://` or `ssh://`. Run Kestrel on the Docker host |
| `vulnerabilities were not checked: Trivy was not found` | Install Trivy on `PATH` or give `--trivy`. The container image already has it |
| `vulnerabilities of <name> are unknown: ...` | Trivy failed. The end of the message is its reason: often no network for the first database download, or a full disk |
| `... is past end of life and its newer advisories are not published` | The operating system is no longer maintained. Move to a current base |
| `aws: no credentials were found in the environment, ...` | See [AWS sign-in](coverage/aws.md#sign-in) |
| `azure: sign-in with the Azure CLI ... failed` | No other login was set. See [Azure sign-in](coverage/azure.md#sign-in) |
| `gcp: no credential: ...` | See [Google Cloud sign-in](coverage/gcp.md#sign-in) |
| `kubernetes: kubeconfig: ...` | Give `--kubeconfig` or set `KUBECONFIG` |
| `... was last scanned N days ago` | Scan it again, or remove it with `kestrel forget` |
| `there is no database there; make one with kestrel scan, or name it with --db` | `--db` points to the wrong place |

### Sensor and audit logs

| Message | Cause and fix |
|---|---|
| `watch needs root, or the CAP_BPF and CAP_PERFMON capabilities; try sudo` | Run the sensor with those rights |
| `watch needs cgroup v2 mounted on /sys/fs/cgroup` | The host uses cgroup v1, which is not supported |
| `watch needs a kernel with BTF (/sys/kernel/btf/vmlinux), Linux 5.8 or newer` | The kernel is too old or built without BTF |
| `watch: cannot attach to ... (is tracefs mounted? ...)` | `sudo mount -t tracefs nodev /sys/kernel/tracing` |
| `... start it with --cgroupns=host` | Kestrel runs in a container that cannot see the host's cgroups |
| `there is no scan yet, so alerts carry no blast radius; run kestrel scan` | Run a scan with the same `--db` |
| `the database has no cluster; ...` | Run `kestrel scan kubernetes` first, or give `--cluster` |
| `the database has more than one cluster; ...` | Give `--cluster` |

### Dashboard, hub and database

| Message | Cause and fix |
|---|---|
| `host not allowed; start kestrel serve with --allow-host to add it` | You browsed by another name. Add `--allow-host <name>` |
| `... bind: address already in use` | Another program has the port. Use `--port` |
| `this hub has no users yet; ...` | Add one with `kestrel user add NAME --admin` |
| `this hub has no TLS and answers only this machine` | See [TLS](hub.md#tls) |
| `the scan is in the local database but did not reach the hub: ...` | The rest of the message says why: address, token or a limit |
| `hub: judging the workspace ... did not finish the last time, ...` | Often too little memory. The next push tries again |
| `<path> belongs to another user` | Run Kestrel as the database's owner, or use another `--db` |
| `the database has schema version N, newer than the 3 this build knows` | Upgrade Kestrel |
| `not a Kestrel database` | `--db` points to some other SQLite file |
