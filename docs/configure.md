# Configuration

Kestrel has no configuration file of its own. It is set by command line flags, a
few environment variables and, if you want your own rules, one YAML file.

`kestrel COMMAND -h` lists the flags of a command. A flag that is on or off is
turned off with `--name=false`. An unexpected extra argument is an error, so a
mistyped command does not run with half of what you meant.

## Commands and exit codes

| Command | What it does |
|---|---|
| `kestrel scan [SOURCE]` | Read one source once, save it and report what is open |
| `kestrel findings` | Show the findings of everything scanned so far |
| `kestrel forget KIND:ID` | Remove a source and judge what is left again |
| `kestrel report --framework NAME` | Report the controls of a compliance framework |
| `kestrel watch [SOURCE]` | Report suspicious activity until stopped |
| `kestrel serve` | Serve the dashboard, and with `--hub` take pushes from other Kestrels |
| `kestrel user ACTION` | Manage the users of a hub |
| `kestrel token ACTION` | Manage the tokens Kestrels push to a hub with |
| `kestrel permissions PROVIDER` | Print the read-only role a scan needs |
| `kestrel admission` | Judge Pods before a cluster creates them |
| `kestrel rules` | List the rules, or check a rules file with `--check` |
| `kestrel version` | Print version, commit and date (`--version` does the same) |
| `kestrel help` | Print the command list |

| Exit code | Meaning |
|---|---|
| 0 | Nothing open at or above `--fail-on`, and everything could be judged |
| 1 | An open finding at or above `--fail-on`; for `watch --once`, there were alerts |
| 2 | Kestrel could not do what was asked |
| 3 | Nothing at or above `--fail-on`, but the result is incomplete |

These codes are those of `scan`, `findings` and `watch --once`. `report` exits 0
when the report was written. Ctrl-C (or `SIGTERM`) stops cleanly; a second one
stops at once.

## `kestrel scan`

The sources are `docker`, `host`, `image REF`, `code DIR`, `kubernetes`, `aws`,
`azure` and `gcp`. Without one it is `docker`. A cloud or cluster is only read
when it is named.

Every source takes these flags.

| Flag | Default | Meaning |
|---|---|---|
| `--db` | `./kestrel.db` | Database the scan is saved in |
| `--format` | `table` | Output: `table`, `json`, `csv` or `sarif` |
| `--fail-on` | `LOW` | Exit 1 only for findings of this severity or worse: `critical`, `high`, `medium` or `low` |
| `--rules` | built-in rules | Rules file, see [Rules](#rules) |
| `--webhook` | `KESTREL_WEBHOOK` | URL to post to when there are findings or the scan is incomplete |
| `--trivy` | `trivy` from `PATH` | Trivy program |
| `--skip-cve` | `false` | Do not look for vulnerabilities |
| `--registry` | none | The registry that `TRIVY_USERNAME`, `TRIVY_PASSWORD` and `TRIVY_REGISTRY_TOKEN` are for |
| `--hub` | none | Address of a hub to send the scan to |
| `--hub-token-file` | `KESTREL_HUB_TOKEN` | File holding the hub token |

Each source adds its own.

| Source | Flag | Default | Meaning |
|---|---|---|---|
| `docker`, `image` | `--docker-host` | `DOCKER_HOST`, then `unix:///var/run/docker.sock` | Docker address; only `unix://` is supported |
| `host` | `--root` | `/` | Directory that holds the file system to read |
| `kubernetes` | `--kubeconfig` | `KUBECONFIG`, then the pod's service account, then `~/.kube/config` | Kubeconfig file |
| `kubernetes` | `--context` | current context | Context of the kubeconfig |
| `kubernetes` | `--secret-names` | `false` | Also list the names of Secrets; needs permission to list them, which also grants their values |
| `aws` | `--profile` | `AWS_PROFILE` | Profile of the AWS CLI; keys in the environment come first |
| `aws` | `--assume-role` | none | ARN of a role to take on first |
| `aws` | `--region` | every region that is on | Region to read; may be repeated |
| `aws` | `--scan-snapshots` | `false` | Read disk snapshots and images that exist already, for vulnerabilities |
| `azure` | `--subscription` | `AZURE_SUBSCRIPTION_ID`, then the Azure CLI's | Subscription to read |
| `azure` | `--all-subscriptions` | `false` | Read every subscription the login can see |
| `azure` | `--cloud` | `AZURE_CLOUD`, else from `AZURE_AUTHORITY_HOST`, else the public cloud | `AzureCloud`, `AzureUSGovernment` or `AzureChinaCloud` |
| `azure` | `--managed-identity` | `false` | Sign in with the identity of the machine |
| `gcp` | `--project` | `GOOGLE_CLOUD_PROJECT`, then the credential's | Project to read |
| `gcp` | `--all-projects` | `false` | Read every project the login can see |
| `aws`, `azure`, `gcp` | `--sample-data` | `false` | Read the start of some stored objects to say what kind of data a store holds |

`--skip-cve` leaves vulnerabilities out. The scan is then incomplete, and images
are not read at all.

Flags, the rules file, the webhook URL and the database are checked before the
scan starts. The first scan that looks for vulnerabilities downloads Trivy's
database and can take minutes.

What a scan of each source reads, and what it does not, is in
[Coverage](coverage.md).

## `kestrel findings`, `report` and `forget`

A scan saves what it saw in the database. Everything saved is judged together, so
a path can cross sources: from a cluster to a cloud account, for instance.

| Command | Flag | Default | Meaning |
|---|---|---|---|
| `findings` | `--severity` | `LOW` | Only this severity or worse |
| `findings` | `--rule` | all | Only this rule; may be repeated |
| `findings` | `--source` | all | Only findings touching this source, as `kind:id`; may be repeated |
| `findings` | `--resource` | all | Only findings about a resource whose id or name holds this text |
| `findings` | `--format` | `table` | `table`, `json`, `csv` or `sarif` |
| `report` | `--framework` | none | Framework to report on |
| `report` | `--list` | `false` | Print the frameworks |
| `report` | `--format` | `text` | `text`, `csv` or `json` |
| all three | `--db` | `./kestrel.db` | Database |
| all three | `--workspace` | `default` | Workspace |
| `report`, `forget` | `--rules` | built-in rules | Rules file |

`kestrel forget KIND:ID` removes a source, for example a machine that no longer
exists, and judges the rest again. `kestrel findings --format json` names the
sources. The frameworks, and what a control's status means, are in
[Compliance reports](coverage/compliance.md).

A source that was last scanned more than 7 days ago is named in a warning, and the
result is not complete until it is scanned again or forgotten.

## `kestrel watch`

Without a source, `watch` watches the programs of this machine. With `kubernetes`,
`aws`, `azure` or `gcp` it reads an audit log.

Every kind of watch takes these flags.

| Flag | Default | Meaning |
|---|---|---|
| `--db` | `./kestrel.db` | Database: alerts are saved here, and the last scan is read from it |
| `--webhook` | `KESTREL_WEBHOOK` | URL every alert is posted to |
| `--rules` | built-in rules | Rules file |
| `--hub` | none | Address of a hub to send alerts to |
| `--hub-token-file` | `KESTREL_HUB_TOKEN` | File holding the hub token |

Use the same `--db` for `scan` and `watch`, so that alerts carry what the last scan
knows about the resource.

### This machine

| Flag | Default | Meaning |
|---|---|---|
| `--containers-only` | `true` | Only report what happens in containers; `--containers-only=false` adds host processes |
| `--docker-host` | `DOCKER_HOST`, then the local socket | Docker address, used for container names |
| `--kill` | none | Kill a container process that matches this rule; may be repeated |

Killing happens only for the rules you name. What it can and can not stop is in
[Runtime](coverage/runtime.md).

### Audit logs

| Source | Flag | Default | Meaning |
|---|---|---|---|
| `kubernetes` | `--audit-log` | required | Audit log file of the API server, or `-` for standard input |
| `kubernetes` | `--cluster` | the only cluster in the database | Cluster the log is of, as its scan names it |
| `aws` | `--profile`, `--assume-role`, `--region` | as for `scan aws` | Login and regions |
| `azure` | `--subscription`, `--cloud`, `--managed-identity` | as for `scan azure` | Login and subscription |
| `gcp` | `--project` | as for `scan gcp` | Project |
| `aws`, `azure`, `gcp` | `--every` | `5m` | How often to look; a minute or more |
| all | `--once` | `false` | Read what is there and stop; exits 1 when there were alerts |

A watch of a cloud covers one account, subscription or project; run one for each.

## `kestrel serve`

| Flag | Default | Meaning |
|---|---|---|
| `--addr` | `127.0.0.1` | Address to listen on; an empty value is refused |
| `--port` | `8080` | Port to listen on |
| `--db` | `./kestrel.db` | Database to show |
| `--rules` | built-in rules | Rules the findings are judged with |
| `--allow-host` | none | Another `Host` name the server answers to; may be repeated |
| `--hub` | `false` | Require a sign-in and take pushes, see [Running a hub](hub.md) |
| `--tls-cert`, `--tls-key` | none | Certificate and key to serve TLS with |
| `--behind-tls-proxy` | `false` | With `--hub`: a proxy in front serves TLS |

**Without `--hub` the dashboard has no login.** Keep it on loopback. It answers
only requests whose `Host` is `localhost`, a loopback address or a name given with
`--allow-host`.

A hub needs a user before it starts, and on an address that is not loopback it
needs TLS or a proxy that serves TLS. See [Running a hub](hub.md).

## Users and tokens of a hub

| Command | Flag | Default | Meaning |
|---|---|---|---|
| `user add NAME`, `user role NAME` | `--admin` | `false` | May read every workspace |
| `user add NAME`, `user role NAME` | `--workspace` | none | Workspace the user may read; may be repeated |
| `token create` | `--workspace` | none | Workspace the token pushes into |
| `token create` | `--source` | none | The one source it pushes, as `kind:id` |
| `token create` | `--days` | never ends | Days until it ends, up to 3650 |
| all actions | `--db` | `./kestrel.db` | Database of the hub |

The other actions are `user password NAME`, `user remove NAME`, `user list`,
`token revoke ID` and `token list`. A password is asked twice without echo, or
read from the first line of standard input. It is never a flag.

## `kestrel permissions`

`kestrel permissions kubernetes|aws|azure|gcp` prints the read-only role a scan
needs, as a ClusterRole, an IAM policy, a custom role or a custom role file. It
signs in to nothing. `--list` prints every operation, the permission it needs and
what it is for. Read the role before you grant it.

## `kestrel admission`

| Flag | Default | Meaning |
|---|---|---|
| `--manifest` | `false` | Print what installs the webhook in a cluster, and stop |
| `--image` | none | Image the manifest runs |
| `--namespace` | `kestrel-system` | Namespace the webhook runs in |
| `--mode` | `warn` | `warn` admits and warns; `deny` refuses what is HIGH or worse |
| `--tls-cert`, `--tls-key` | none | Certificate and key the server serves with |
| `--tls-ca` | a new one | CA of the certificate, written into the manifest |
| `--listen` | `:8443` | Address the server listens on |
| `--cluster` | none | Name of the cluster, which rule exceptions name |
| `--rules` | built-in rules | Rules file; not used with `--manifest` |

See [Kubernetes](coverage/kubernetes.md) for what admission checks and what it lets
through.

## `kestrel rules`

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `table` | `table` or `json` |
| `--rules` | built-in rules | Rules file to list |
| `--check` | none | Check this rules file and say how many rules it puts in force |

## Environment variables

### Kestrel's own

| Variable | Used by | Meaning |
|---|---|---|
| `KESTREL_WEBHOOK` | `scan`, `watch` | Webhook URL. Prefer it to `--webhook`, which shows the token in the process list |
| `KESTREL_HUB_TOKEN` | `scan`, `watch` with `--hub` | Token of the hub |

### Logins and places

Kestrel reads the variables the providers' own tools use. The order in which it
tries them is on the coverage page of each provider.

| For | Variables |
|---|---|
| Docker | `DOCKER_HOST` |
| Kubernetes | `KUBECONFIG`, `KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT` |
| [AWS](coverage/aws.md) | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, `AWS_EC2_METADATA_DISABLED` |
| [Azure](coverage/azure.md) | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_SUBSCRIPTION_ID`, `AZURE_CLOUD`, `AZURE_AUTHORITY_HOST`, `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` |
| [Google Cloud](coverage/gcp.md) | `GOOGLE_APPLICATION_CREDENTIALS`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_QUOTA_PROJECT`, `CLOUDSDK_CONFIG`, `CLOUDSDK_CORE_PROJECT`, `GCLOUD_PROJECT`, `APPDATA` |

### What reaches Trivy

Trivy gets only the variables it needs: paths, proxies, certificates
(`SSL_CERT_FILE`, `SSL_CERT_DIR`), `TRIVY_CACHE_DIR`, `TRIVY_DB_REPOSITORY`,
`TRIVY_JAVA_DB_REPOSITORY`, `TRIVY_CHECKS_BUNDLE_REPOSITORY` and, for some
targets, a login. `TRIVY_` variables that filter a report, `GITHUB_TOKEN`,
`GITLAB_TOKEN` and Kestrel's own variables are never passed on. Which logins go
with which target is in [Images, hosts and code](coverage/images-hosts-code.md).

## Webhooks

The URL must be `https`; plain `http` is accepted only for this machine.
Redirects are not followed and the time limit is 10 seconds for each message.
Error messages name the host only, never the path or the token.

| URL | Message |
|---|---|
| `hooks.slack.com` or `hooks.slack-gov.com` | Slack text message, cut at 30,000 characters |
| `discord.com`, `discordapp.com` (also `ptb.` and `canary.`) under `/api/webhooks/` | Discord message with mentions turned off, cut at 2,000 characters |
| Any other | JSON with `schema_version` 1 and `kind` `findings` or `alert` |

A scan posts when it has findings that no exception accepts, or is incomplete. A
cut message says how many lines were left out.

A watch of this machine tries to deliver each alert once. A watch of an audit log
keeps up to 500 alerts that could not be delivered and tries again, so an alert
can arrive twice. With `--once` it exits with an error while alerts are still
waiting.

## Dashboard API

All routes answer `GET` with JSON, except `/`, which is the dashboard page. On a
hub they need a session.

| Path | Returns |
|---|---|
| `/api/me` | Who is signed in |
| `/api/workspaces` | Workspaces the user may read |
| `/api/overview` | Counts for the front page |
| `/api/findings`, `/api/finding?id=` | Findings, or one of them |
| `/api/graph` | Nodes and edges on the attack paths |
| `/api/resources`, `/api/resource?id=` | Inventory, or one resource |
| `/api/identities` | Identities and what they can reach |
| `/api/compliance?framework=` | One compliance report |
| `/api/alerts` | Newest alerts |
| `/api/sources` | Sources and when each was scanned |

`workspace` picks the workspace. Lists take `limit` (default 100, at most 1,000)
and `offset`. Findings also take `state`, `q`, `severity`, `category`, `source`
and `paths=1`; resources take `q`, `type` and `source`.

A hub also takes `POST` on `/api/login`, `/api/logout`, `/api/ingest/scan` and
`/api/ingest/alerts`. Any other method is refused.

## Rules

`kestrel rules` lists the built-in rules: attack paths, single-resource checks,
combined conditions of a container or workload, programs and connections, and
audit log entries.

`--rules file.yaml` replaces the built-in rules. A file that starts with
`extends: builtin` keeps them and adds to them, and `disable` switches some off.

```yaml
extends: builtin
disable: [AWS-AI-002]

posture_rules:
  - id: ACME-001
    severity: HIGH
    category: network
    title: Machine takes SSH from the internet
    resource: MACHINE
    where:
      - property: open_ports
        reaches: [22]
        protocol: tcp
    fix: Close port 22 to the internet.

runtime_rules:
  - id: ACME-RT-1
    severity: HIGH
    title: Application keys read from a container
    event: file
    match_paths: [/srv/app/keys/*]

activity_rules:
  - id: ACME-AUD-1
    severity: MEDIUM
    title: Many secrets read by one actor
    provider: kubernetes
    actions: ["kubernetes:get secrets*", "kubernetes:list secrets*"]
    where:
      - field: succeeded
        is: true
    count: 20
    within_minutes: 5

exceptions:
  - rule: ACME-001
    resource: "*bastion*"
    reason: The jump host, reviewed by the security lead
    until: 2027-06-30
```

Check a file before you use it:

```sh
kestrel rules --check rules.yaml
```

A command that needs a kind of rule refuses a file that has none of it: a file
with `runtime_rules` only can be used by `watch` and not by `scan`.

### Rule kinds

Every rule needs an `id` (1 to 32 letters, digits, `_` or `-`, used once), a
`severity` (`CRITICAL`, `HIGH`, `MEDIUM` or `LOW`) and a `title`. Any rule but a
runtime rule may name `controls`, such as `soc2: [CC6.1]`.

| Key | Judges | Its own fields |
|---|---|---|
| `static_rules` | A container or workload that meets **all** conditions | `conditions`, `fix` |
| `posture_rules` | Each resource of one type by itself | `resource`, `where`, `category`, `fix` (required); `provider`, `applies`, `why`, `admission` |
| `path_rules` | A chain of resources an attacker can move along | `path`, `why`, `fix` |
| `runtime_rules` | A program start, file open or connection on a watched machine | `event`, `match_binaries`, `not_binaries`, `match_paths`, `match_ports`, `match_addresses` |
| `activity_rules` | Entries of an audit log | `provider`, `actions` (required); `where`, `count`, `within_minutes`, `fix` |

**Static conditions.** `internet_exposed`, `is_root`, `privileged`,
`sensitive_mount` and `has_secret` can only be set to `true`.
`min_cve_severity` takes a severity; a vulnerability of unknown severity never
meets it.

**Conditions of posture and path rules** name a `property` and one of `is`, `not`,
`in`, `matches` (with `*` and `?`), `contains`, `reaches` (ports, optionally with
`protocol: tcp` or `udp`), `at_least`, `below` or `older_than_days`. `any` takes
two or more conditions of which one must hold. Path rules may also use `known`. A
property that was not read makes the answer unknown, not passing. The resource
types, properties and edges are listed in
[architecture.md](architecture.md).

**Paths** start at a step with a `node` and move with steps that name an `edge`, a
`node` and optionally `where`, `hops` (1 to 8) and `subject`. A `has` step asks for
a weakness of the resource just reached. A path has at most 12 edges.

**Runtime rules.** `event` is `exec` (the default), `file` or `connect`. `exec`
needs `match_binaries`, `file` needs `match_paths` and `connect` needs
`match_ports` or `match_addresses` (ranges such as `10.0.0.0/8`). A path may end
in `*`, or use `*` for a whole directory name. A process name is cut at 15
characters, so `not_binaries` reduces noise but is not a control.

**Activity rules.** `actions` may use `*` and `?`. `where` compares `actor`,
`actor_kind`, `source_address`, `user_agent`, `target`, `region`, `succeeded`,
`mfa`, `root` or `anonymous` with `is`, `not` or `matches`. What the log did not
say matches nothing. `count` with `within_minutes` alerts only when one actor did
it that often.

### Exceptions

An exception accepts findings that are known and wanted. It names a `rule`, a
`resource` (the id of the resource, `*` allowed) and a `reason`, and optionally
`until`, its last day. An accepted finding stays visible as accepted, does not
affect the exit code and does not fail a compliance control. An exception that has
ended, or matches nothing, is named in a warning. Exceptions do not apply to
alerts of a watch.

A file does not load, and nothing runs, if it has an unknown field, is larger than
1 MiB, holds more than one YAML document or none, or has a rule or exception that
is not valid.

## What counts as a secret or a sensitive mount

**Secrets.** A value shaped like an AWS access key id, a GitHub token, a private
key block, a URL with a password, an `sk-` API key or an Azure storage account key
is reported whatever the variable is called. Otherwise the name decides:

- Names ending in `_FILE`, `_PATH`, `_ARN` or `_SECRET_NAME`, and `PWD`, are
  ignored.
- A name ending in `_SECRET_ID` is reported only when the value is a UUID.
- Names ending in `password`, `passwd`, `passphrase`, `secret`, `secret_key`,
  `secret_access_key`, `_pass` or `_pwd` are reported unless the value is empty,
  an on/off word (`0`, `1`, `true`, `false`, `yes`, `no`, `on`, `off`) or a path
  under `/run/secrets/`. A numeric password is reported.
- Other credential-like names (containing `secret`, `password`, `token`,
  `api_key`, `access_key`, `private_key`, `credential`, `pass` or `pwd`) are also
  left alone when the value is a number, a duration, a file path or an ARN.

Only the variable name, and for an AWS access key its public id, is stored and
shown. The value is never written anywhere.

**Sensitive mounts.** `docker.sock`, `containerd.sock`, `crio.sock`,
`podman.sock`, the host's `/`, and anything equal to, inside or containing
`/etc`, `/proc`, `/sys`, `/root`, `/boot`, `/dev`, `/run`, `/var/run`,
`/var/lib/docker` or `/var/lib/kubelet`. Read-only mounts of `/etc/localtime`,
`/etc/timezone` and `/etc/resolv.conf` are not counted.

## Fixed limits

These can not be changed.

| Limit | Value |
|---|---|
| Scans kept of each source | 5 |
| Evaluations kept of each workspace | 20 |
| Alerts kept of each workspace | 100,000 |
| Findings of one rule | 2,000 |
| Time Trivy may take for one target | 30 minutes |
| Trivy output for one target | 64 MiB |
| Same rule, container and file on a watched machine | one alert per 10 seconds |
| Alerts of one rule in one container | 20 a minute |
| Alerts of one audit rule for one actor | 20 a minute |
| Queue of each notifier of a watched machine | 100 alerts, 15 seconds to send each |

What a push to a hub may hold is in [Running a hub](hub.md#what-a-push-may-hold).
