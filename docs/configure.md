# Configuration

Kestrel has no configuration file of its own. It is set by command line flags, a
few environment variables and, if you want your own rules, one YAML file.

A flag that is on or off is turned off with `--name=false`. Unexpected extra
arguments are an error, so a mistyped command does not run with half of what you
meant.

## Commands and exit codes

| Command | What it does |
|---|---|
| `kestrel scan` | Look at the running containers once and report attack paths |
| `kestrel watch` | Report suspicious program starts until stopped (Linux only) |
| `kestrel serve` | Serve the read-only dashboard |
| `kestrel version` | Print version, commit and date (`--version` does the same) |
| `kestrel help` | Print the command list |

| Exit code | Meaning |
|---|---|
| 0 | Nothing found, and everything could be judged |
| 1 | There are findings |
| 2 | Kestrel could not do what was asked |
| 3 | No findings, but the scan is incomplete |

Ctrl-C (or `SIGTERM`) stops cleanly. A second one stops at once.

## `kestrel scan`

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `table` | Output: `table`, `json` or `sarif` |
| `--db` | `./kestrel.db` | Database file the scan is saved in |
| `--webhook` | `KESTREL_WEBHOOK` | URL to post to when there are findings or the scan is incomplete |
| `--rules` | built-in rules | Rules file; it replaces the built-in rules |
| `--trivy` | `trivy` from `PATH` | Trivy program |
| `--skip-cve` | `false` | Do not look for vulnerabilities |
| `--docker-host` | `DOCKER_HOST`, then `unix:///var/run/docker.sock` | Docker address; only `unix://` is supported |

Flags, the rules file, the webhook URL and the database are checked before the
scan starts. A rules file with no `static_rules` is refused.

A scan run with `--skip-cve` is always marked incomplete, because no container
was checked for vulnerabilities.

## `kestrel watch`

| Flag | Default | Meaning |
|---|---|---|
| `--db` | `./kestrel.db` | Database: alerts are saved here, and the last scan is read from it |
| `--webhook` | `KESTREL_WEBHOOK` | URL every alert is posted to |
| `--rules` | built-in rules | Rules file; it replaces the built-in rules |
| `--containers-only` | `true` | Report only programs started in containers; `--containers-only=false` adds host processes |
| `--docker-host` | `DOCKER_HOST`, then `unix:///var/run/docker.sock` | Docker address, used for container names |

A rules file with no `runtime_rules` is refused. Alerts go to standard output and
messages about the watcher itself go to standard error.

Use the same `--db` for `scan` and `watch`, so that alerts carry what the last
scan knows about the container.

## `kestrel serve`

| Flag | Default | Meaning |
|---|---|---|
| `--addr` | `127.0.0.1` | Address to listen on; an empty value is refused |
| `--port` | `8080` | Port to listen on |
| `--db` | `./kestrel.db` | Database to show |
| `--allow-host` | none | Another `Host` name the dashboard answers to; may be repeated |

The dashboard has no login and no TLS. It answers only requests whose `Host` is
`localhost`, a loopback address or a name given with `--allow-host`, and only
`GET` and `HEAD`.

| Path | Returns |
|---|---|
| `/` | The dashboard page |
| `/api/graph` | Nodes and edges on the attack paths of the last scan |
| `/api/findings` | `taken_at`, `complete`, `warnings` and `findings` of the last scan |
| `/api/alerts?limit=N` | The newest runtime alerts; default 100, at most 1000 |

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `KESTREL_WEBHOOK` | `scan`, `watch` | Webhook URL. Prefer it to `--webhook`, which shows the token in the process list |
| `DOCKER_HOST` | `scan`, `watch` | Docker address when `--docker-host` is not given |
| `TRIVY_CACHE_DIR` | `scan` | Where Trivy keeps its databases |
| `TRIVY_DB_REPOSITORY` | `scan` | Where Trivy downloads its vulnerability database from |
| `TRIVY_JAVA_DB_REPOSITORY` | `scan` | Where Trivy downloads its Java database from |

No other `TRIVY_` variable reaches Trivy, because several of them can hide
results. `KESTREL_WEBHOOK` is not passed to Trivy either. Trivy runs in an empty
temporary directory, so a `trivy.yaml` or `.trivyignore` near you has no effect.

## Webhooks

The URL must be `https`; plain `http` is accepted only for a loopback address.
Redirects are not followed, the time limit is 10 seconds and there is one
attempt. Error messages name the host only, never the path or the token.

| URL | Message |
|---|---|
| `hooks.slack.com` or `hooks.slack-gov.com` | Slack text message |
| `discord.com`, `discordapp.com` (also `ptb.` and `canary.`) under `/api/webhooks/` | Discord message with mentions turned off |
| Any other | JSON with `schema_version` 1 and `kind` `findings` or `alert` |

Long messages are cut at 30000 characters for Slack and 2000 for Discord, and the
message says how many lines were left out.

## Rules

`--rules file.yaml` replaces the built-in rules, so copy the ones you want to
keep.

```yaml
static_rules:
  - id: TOXIC-001
    severity: CRITICAL
    title: Internet-exposed root container with Critical CVE
    conditions:
      internet_exposed: true
      is_root: true
      min_cve_severity: CRITICAL

runtime_rules:
  - id: RT-001
    severity: HIGH
    title: Shell started inside container
    match_binaries: [sh, bash, dash, zsh, ash, busybox]
```

A static rule fires for a container that meets **all** of its conditions.

| Condition | True when |
|---|---|
| `internet_exposed` | Reachable from beyond the host: a published port not bound to loopback, host networking, or sharing the network of such a container |
| `is_root` | The container user is empty, `root` or UID 0 |
| `privileged` | The privileged flag, or added capability `ALL` or `SYS_ADMIN` |
| `sensitive_mount` | A runtime socket, `/`, or a sensitive host directory is mounted |
| `has_secret` | An environment variable looks like it holds a secret |
| `min_cve_severity` | The image has a CVE of at least this severity |

The boolean conditions can only be set to `true`. A CVE of `UNKNOWN` severity
never satisfies `min_cve_severity`.

A runtime rule fires when the base name of the file run, or the process name, is
in `match_binaries`.

A rules file does not load, and nothing runs, if it has an unknown field, is
larger than 1 MiB, holds more than one YAML document or none, has an `id` that is
not 1 to 32 letters, digits, `_` or `-` or is used twice, has a `severity` other
than `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`, lacks a `title`, has a static rule
with no condition, or has an empty `match_binaries` or a path in it.

### Built-in rules

| Id | Severity | Fires when |
|---|---|---|
| TOXIC-001 | Critical | Exposed, root and a Critical CVE |
| TOXIC-002 | Critical | Exposed and a sensitive host path mounted |
| TOXIC-003 | High | Exposed and a secret in the environment |
| TOXIC-004 | Critical | Exposed and privileged |
| RT-001 | High | `sh`, `bash`, `dash`, `zsh`, `ash` or `busybox` started |
| RT-002 | High | `curl`, `wget`, `nc`, `ncat`, `nmap` or `socat` started |
| RT-003 | Critical | `apt`, `apt-get`, `apk`, `yum`, `dnf`, `pip` or `pip3` started |

## What counts as a secret or a sensitive mount

**Secrets.** A value shaped like an AWS access key id, a GitHub token, a private
key block, a URL with a password or an `sk-` API key is reported whatever the
variable is called. Otherwise the name decides:

- Names ending in `_FILE` or `_PATH`, and `PWD`, are ignored.
- Names ending in `password`, `passwd`, `passphrase`, `secret`, `secret_key`,
  `secret_access_key`, `_pass` or `_pwd` are reported unless the value is empty,
  an on/off word (`0`, `1`, `true`, `false`, `yes`, `no`, `on`, `off`) or a path
  under `/run/secrets/`. A numeric password is reported.
- Other credential-like names (containing `secret`, `password`, `token`,
  `api_key`, `access_key`, `private_key`, `credential`, `pass` or `pwd`) are also
  left alone when the value is a number, a duration or a file path.

Only the variable name is stored and shown. The value is never written anywhere.

**Sensitive mounts.** `docker.sock`, `containerd.sock`, `crio.sock`,
`podman.sock`, the host's `/`, and anything equal to, inside or containing
`/etc`, `/proc`, `/sys`, `/root`, `/boot`, `/dev`, `/run`, `/var/run`,
`/var/lib/docker` or `/var/lib/kubelet`. Read-only mounts of `/etc/localtime`,
`/etc/timezone` and `/etc/resolv.conf` are not counted. A local volume that binds
a host directory is judged like a bind mount; volumes of other drivers are not.

## Fixed limits

| Limit | Value |
|---|---|
| Scans kept in the database | 20 |
| Runtime alerts kept | 100,000 |
| Time Trivy may take per image | 30 minutes |
| Trivy output per image | 64 MiB |
| Same rule, container and file | one alert per 10 seconds |
| Alerts per rule and container | 20 a minute |
| Queue per notifier | 100 alerts, 15 seconds to send each |
