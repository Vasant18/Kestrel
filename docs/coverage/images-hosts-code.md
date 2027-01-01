# Images, hosts and code

Vulnerabilities, misconfigurations and secrets come from
[Trivy](https://github.com/aquasecurity/trivy), which Kestrel runs as a program.
The collectors were tested with Trivy 0.77.0, its official image.

## What is read

| Scan | What Trivy is run as | What Kestrel reads itself |
|---|---|---|
| Docker containers | `trivy image --image-src docker` by image id | |
| Images of a cluster or cloud scan | `trivy image --image-src remote` by digest, once per image | |
| `kestrel scan image REF` | `trivy image` by the reference | |
| `kestrel scan host [--root DIR]` | `trivy rootfs` with the vulnerability scanner | the files listed under [Host](#host) |
| `kestrel scan code DIR` | `trivy fs --scanners vuln,misconfig,secret` | `.git/config`, ignore comments, Terraform module sources, manifests without a lock file |
| Disks, with `--scan-snapshots` | `trivy vm --aws-region R ebs:snap-…` or `ami:ami-…` | |

`--skip-cve` leaves vulnerabilities out. A host is still read for its settings and
code for misconfigurations and secrets; an image is then not read at all.

A missing Trivy is a warning. A target that was not read, or only partly, makes the
scan incomplete, and so does an operating system that is past end of life.

### What Trivy leaves out without saying so

Trivy ends well and reports nothing wrong for a file it could not parse or open, so
Kestrel runs it with `--debug` and reads the log. For images, hosts, disks and code:

- A package file or list that could not be parsed or read is named in a warning,
  and `cve_scan` is `failed`, not `ok`. What was found is kept.
- A known operating system with no installed packages at all means the package
  database is missing or unreadable: the same applies. An image built from nothing,
  with no operating system in it, is not affected.

The log lines looked for are those of Trivy 0.77.0. Another version may word them
differently.

### What a Trivy run gets

- A new, empty working directory, so that no `trivy.yaml`, `.trivyignore` or
  `trivy-secret.yaml` changes what is reported.
- Fixed arguments, with the target after `--`. Image references, image ids,
  snapshot and image ids of a disk and regions must have their expected form.
- Only the environment variables it needs: paths, proxies, certificates, where
  Trivy keeps its databases, and for some targets a login (below). `TRIVY_`
  variables that filter a report, `GITHUB_TOKEN`, `GITLAB_TOKEN` and Kestrel's own
  variables are never passed on.
- 30 minutes and 64 MiB of output for each target.

| Target | Logins passed on |
|---|---|
| Docker containers | `DOCKER_*` of the engine |
| Images of a registry | Docker config, `REGISTRY_AUTH_FILE`, `AWS_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_*` |
| Disks | `AWS_*`, and the `--profile` of the scan |
| Host, code | none |

`TRIVY_USERNAME`, `TRIVY_PASSWORD` and `TRIVY_REGISTRY_TOKEN` are offered by Trivy
to any registry. In a scan of a cluster or cloud the workloads name the
registries, so these are passed on only for images of the registry given with
`--registry HOST`. `kestrel scan image` passes them on, because the image was
named on the command line.

## Images

An image found by another scan is read only when its digest is known. One known by
a tag alone is reported as not scanned: the tag may name something else by now.
From a registry Trivy takes the `linux/amd64` form of an image made for several
platforms.

Besides vulnerabilities an image scan records the user the image runs as, the
variables of its configuration that look like credentials (by name, with the id of
an AWS access key, never the value) and the repository named in its
`org.opencontainers.image.source` label, which links it to a code scan.

## Host

The node is `machine:host:<hash of /etc/machine-id>`, the same as the machine of a
Docker scan. Everything is read inside `--root` (`os.Root`): a link can not lead
out, only regular files are opened and every read is bounded. An absolute link at
the end of a path is followed from the root of the tree; one in the middle of a
path is refused and the fact stays unknown.

| Fact | Read from | Left unknown when |
|---|---|---|
| `os` | `os-release` | no file: there is no scan |
| `ssh_root_login`, `ssh_password_auth` | `/etc/ssh/sshd_config`, else `/usr/etc/ssh/sshd_config`, and what it includes | it can not be read, a quote is not closed, the server is installed and neither file is there, a `Match` block allows what is refused otherwise, or only dropbear is there |
| `shadow_open`, `sudoers_open` | permissions of `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d` | they can not be listed |
| `auto_update` | apt periodic settings; dnf-automatic or yum-cron units and settings | neither family, or an image based system |
| `host_firewall` | `ufw.conf`, enabled units of firewalld, nftables, iptables | none of these tools is there |

The SSH server's lines are split into words the way OpenSSH splits them, quotes and
comments included. Of `apt.conf.d` only the names apt reads count: letters, digits,
`-`, `_` and `.`, with no extension or `.conf`, and not starting with a dot.

The settings are what the files say. Whether a service runs, which rules a
firewall holds, the owner of a file and settings given on a command line are not
read.

`trivy rootfs` skips the file systems of containers (`var/lib/docker`,
`containerd`, `containers`, `kubelet`, `rancher`). Run as root: a file an ordinary
user may not read is named in a warning, and a package list that can not be read
makes the machine's vulnerabilities unknown.

Trivy says nothing about a directory it may not list, so Kestrel lists every
directory itself, apart from those skipped and `proc`, `sys` and `dev`, and warns
about the ones refused. It goes 256 levels deep and through at most 2,000,000
directories, and says when that was not all of them. This is a second pass over the
directories of the machine: on a heavily loaded test machine it took several times as long as a plain
listing; its time on a Linux machine has not been measured.

`instance_id` joins the machine to the cloud's node. It is set only when the files
say it without a network request:

| Cloud | Recognised by | Id from |
|---|---|---|
| AWS | DMI system vendor or product version | DMI asset tag, `/var/lib/cloud/data/instance-id` |
| Azure | DMI chassis tag | `resourceId` in `/run/cloud-init/instance-data.json` |
| Google Cloud | DMI product name | host name and zone in the same file |

The cloud-init forms follow its documentation and were not tried on a real
machine. With `--root` on a mounted disk there is no `/sys` or `/run`, so there is
usually no `instance_id`.

## Code

The repository is `repo:<host/owner/name>` from the `origin` remote, or
`local/<directory>-<hash>` without one. `.git/config` is only read; git is never
run with it, and a user name or password in the address is dropped. A `.git` that
is a file (a worktree or a submodule) is not followed.

Kept of a finding: the check or rule, severity, title, file and line. Never the
matched text, the source lines or the message of a check. For an AWS secret the
lines are read once more to keep the id of the access key, which is public.

Things that are not checked, each with a warning:

- `trivy:ignore` and `tfsec:ignore` comments, which switch checks off. A
  `.trivyignore` in the repository is named too, although Kestrel does not apply it.
- Files Trivy could not parse or was not allowed to read (see above). A YAML file
  too broken to be recognised as a manifest is not logged either, and is not
  noticed.
- Dependencies declared without a lock file of the same ecosystem in the same
  directory or one above it, where a workspace keeps it. Looked for: npm, Ruby,
  Rust, PHP, Python, Gradle, .NET, Scala, Elixir, Dart and Swift. A lock file above
  also covers a project below that is not part of its workspace.
- Development dependencies are left out by Trivy and are not reported.

When a file could not be read or a lock file is missing, `cve_scan` of the
repository is `failed`, and a count of critical or high vulnerabilities is given
only when some were found, so that CODE-009 and CODE-010 do not pass.

**Terraform modules are downloaded.** Trivy fetches the remote modules the code
calls, and no flag stops it: scanning code you do not trust makes your machine
contact hosts it chooses. Kestrel gives Trivy an empty home directory and no
cloud or git login, and warns, but it does not block the network. Scan such code
where outgoing traffic, including to the metadata address, is blocked.

`ssh` is not used, because OpenSSH reads the account's keys whatever the home
directory is said to be. git may use only `https`, with no settings or saved logins,
and an `ssh` that always fails comes first on the path. A module that needs `ssh`
is therefore not downloaded and is named as not checked. A program that started
`ssh` by its full path would not be stopped by this.

## Disks

Only AWS, with `--scan-snapshots`, and only snapshots and images that exist
already. **This has not been run against an AWS account.** Trivy marks it
experimental.

The result is of the copy, not of the running disk: a copy older than 7 days, or
of unknown age, is named in a warning. An image (`ami:`) shows what the machine
started from, not what was installed since.

The login is the one in the environment or `--profile`; a role taken with
`--assume-role` is not handed to Trivy. It needs `ec2:DescribeImages`,
`ebs:ListSnapshotBlocks`, `ebs:GetSnapshotBlock`, and `kms:Decrypt` for encrypted
snapshots. Public snapshots, Marketplace images, LVM and ZFS are not supported by
Trivy.

Disks of Azure and Google Cloud machines are not supported.

## Rules

| Rule | Severity | Fails when |
|---|---|---|
| CODE-001, CODE-002 | HIGH, MEDIUM | a Terraform, CloudFormation or ARM check of that severity fails (CRITICAL counts as HIGH) |
| CODE-003, CODE-004 | HIGH, MEDIUM | a Kubernetes or Helm check fails |
| CODE-005, CODE-006 | HIGH, MEDIUM | a Dockerfile check fails |
| CODE-007 | LOW | any check of LOW or unknown severity fails |
| CODE-008 | HIGH | a secret is in a file |
| CODE-009, CODE-010 | HIGH, MEDIUM | a dependency has a CRITICAL or HIGH vulnerability |
| CODE-011 | LOW | comments turn checks off |
| CODE-012 | MEDIUM | a remote Terraform module has no version or ref |
| IMG-001 | LOW | the image is built to run as root |
| IMG-002 | HIGH | a variable of the image holds a secret |
| IMG-003 | MEDIUM | the image's operating system is past end of life |
| HOST-001 | MEDIUM | `PermitRootLogin yes` |
| HOST-002 | MEDIUM | a password alone signs in over SSH |
| HOST-003, HOST-004 | HIGH | others than root can reach the password hashes or change the sudo rules |
| HOST-005 | MEDIUM | updates are not installed automatically |
| HOST-006 | LOW | a firewall tool is there and none is set to start |
| HOST-007 | HIGH | the operating system is past end of life |

The `HOST` rules judge machines whose files were read, also when the machine was
joined with the cloud's node of it. `CODE-009` and `CODE-010` count the
repository's vulnerabilities; the paths to data and accounts use the
vulnerabilities of machines, containers and workloads.
