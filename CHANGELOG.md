# Changelog

## Unreleased

Kestrel goes beyond one Docker host. Most of what is new has been tried only
against stand-ins; the README says which parts.

- `kestrel scan` reads more sources: a Linux machine, an image, a directory of
  code, a Kubernetes cluster, and AWS, Azure and Google Cloud.
- All sources go into one graph, and attack path rules follow it from the
  internet, a weakness or a leaked key to data or administrator rights.
- Sensitive data sampling of cloud object stores, with `--sample-data`.
- `kestrel report`: compliance reports for eight frameworks, including what
  Kestrel does not cover.
- `kestrel watch` also reports network connections, opened files and socket files,
  can end a process with `--kill`, and reads the audit logs of the three clouds and
  of Kubernetes.
- `kestrel admission`: a Kubernetes webhook that warns about or refuses risky
  objects.
- A hub for many machines, with users, roles, workspaces and source tokens.
- `kestrel permissions`: the smallest role each cloud or cluster scan needs.
- CSV output, and a `fix` line on every finding.

Changes for people who use v0.1.0:

- A v0.1.0 database is upgraded when it is first opened. Alerts, findings and the
  newest scan are kept. v0.1.0 cannot open it afterwards, so copy it first if you
  may go back.
- The database keeps the last 5 scans of each source, not the last 20.
- Findings have new `category` and `fix` lines.

## v0.1.0

First release.

- `kestrel scan`: reads the running containers, their published ports, user,
  privileges, mounts and environment, adds vulnerabilities from Trivy, and
  reports the combinations that make an attack path. Output as a table, JSON or
  SARIF.
- `kestrel watch`: an eBPF sensor that reports shells, download tools and
  package managers starting inside containers, with what each container exposes.
- `kestrel serve`: a local dashboard of the attack paths, findings and alerts.
- Slack, Discord and JSON webhooks.
- A test lab of deliberately weak containers.
