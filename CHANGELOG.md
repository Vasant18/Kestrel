# Changelog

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
