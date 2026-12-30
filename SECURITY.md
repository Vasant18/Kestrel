# Security

## Reporting a problem

Report a vulnerability privately: on the repository page, open **Security**,
then **Report a vulnerability**. Please do not open a public issue for it.

Say what you did, what happened and which version (`kestrel --version`). A
reply should reach you within a week. This is an early release maintained by one
person, so fixes are made on the latest version only.

## What to keep in mind when running it

- `scan` and `watch` use the Docker socket. Access to it is control of the host.
  Kestrel only reads from it, but the process could do more if it were taken
  over.
- `watch` loads a kernel program and needs root or `CAP_BPF` and `CAP_PERFMON`.
- The dashboard has no login. It listens on `127.0.0.1` unless told otherwise.
- The webhook URL is a credential. Put it in `KESTREL_WEBHOOK`, not on the
  command line.
- The database holds your findings and is created readable by its owner only.
  Kestrel refuses one that belongs to another user.
- `watch` matches the name of the program that starts. Someone who knows that
  can rename a tool to get past it. It is an alarm, not a lock.

Kestrel has not been audited by a third party.
