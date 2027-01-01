# Running a hub

A hub is one Kestrel that others report to. Hosts and scheduled cloud scans push
what they saw, the hub judges it, and people read the result after signing in.
Without `--hub`, `kestrel serve` shows only what is in its own database, has no
login and takes no pushes.

## Set one up

A token is for one source, so first find out what the source is called. Run the
scan once on the host, without `--hub`. For each thing it scanned it prints a
line with the source in brackets after the name, such as
`web-01 (docker:4c1b…): 3 containers`.

Then, on the machine that will be the hub, with that source:

```sh
kestrel user add alice --admin --db /var/lib/kestrel/hub.db
kestrel token create --workspace default --source docker:4c1b… --db /var/lib/kestrel/hub.db
kestrel serve --hub --db /var/lib/kestrel/hub.db
```

On a host that reports to it:

```sh
export KESTREL_HUB_TOKEN=kst_...      # or --hub-token-file FILE, mode 0600
kestrel scan --hub https://hub.example.com
kestrel watch --hub https://hub.example.com
```

A push that fails makes `scan` exit 2. The host's own database still has the
scan. The hub notes it against the source, and until a push of that source gets
through, the workspace says why and is not shown as complete.

As started above the hub answers this machine only. To let others reach it, see
[TLS](#tls).

## Workspaces

A workspace is a team or a customer. Nothing is merged across workspaces and no
request shows another one's data. A workspace exists once a token names it. Its
name has lower case letters, digits, `.`, `_` and `-`, at most 63.

Put sources that do not trust each other in different workspaces. Inside one
workspace the graph is shared: a source can name images, vulnerabilities, data
classes and repositories that other sources also use, and two sources of the same
kind (two AWS accounts) can describe the same resource id.

## Users

```sh
kestrel user add NAME --admin                              # reads every workspace
kestrel user add NAME --workspace team-a --workspace lab   # reads these two
kestrel user password NAME                                 # ends their sessions
kestrel user role NAME --workspace team-a
kestrel user remove NAME
kestrel user list
```

Users are managed only here, on the hub's own command line, with `--db`. There is
no page or route that changes them.

- A password has at least 12 characters. It is typed without echo, or read from
  the first line of a pipe. It is never a flag.
- It is stored as PBKDF2-HMAC-SHA-256 with 600,000 rounds and a 16-byte salt.
- A session lasts 12 hours, in a cookie that scripts can not read, is not sent
  with requests from other sites and is only sent over a secure connection
  (browsers count `http://localhost` and `http://127.0.0.1` as one; if a browser
  does not, use TLS).
- A new role applies from the next request.
- Five failed sign-ins a minute are allowed for each address and for each name.
  Somebody who knows a name can keep it locked by failing on purpose; the lock
  ends a minute after the last failure that was counted.

The database holds a user's role as `admin`, or `viewer:` and the workspaces
separated by commas. A value of any other form gives no access.

## Tokens

```sh
kestrel token create --workspace team-a --source aws:111122223333 --days 90
kestrel token list
kestrel token revoke ID
```

A token starts with `kst_`, is shown once and is stored only as a hash. It can
push the scans and alerts of one source into one workspace. It can read nothing,
and it can not sign in. The source is written `kind:id`, with a kind of `docker`,
`host`, `kubernetes`, `aws`, `azure`, `gcp`, `code` or `image`.

A token that ends keeps its end in the `created_at` column, after a slash:
`2026-01-01T00:00:00Z/2026-04-01T00:00:00Z`.

## TLS

A hub that is not on loopback needs one of these two, and refuses to start
without.

**Its own certificate:**

```sh
kestrel serve --hub --addr 0.0.0.0 --tls-cert hub.crt --tls-key hub.key \
  --allow-host hub.example.com
```

TLS 1.2 or newer. The hub does not renew the certificate or read a new one while
it runs; restart it after you replace the files.

**A proxy that serves TLS:**

```sh
kestrel serve --hub --behind-tls-proxy --allow-host hub.example.com
```

The connection from the proxy to the hub is not encrypted, so keep the hub on
loopback, or on a network that only the proxy can reach. The hub believes the
last entry of `X-Forwarded-For`, with or without a port, when it counts failed
sign-ins: if others can reach the hub directly, they can choose that entry. The
proxy must add that entry itself, pass the
`Host` header on and take bodies of 64 MiB. For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    client_max_body_size 65m;
    proxy_read_timeout 300s;
}
```

`--allow-host` is needed in both cases: the hub answers only to loopback names
and the names you give, which stops another web page from reaching it under its
own name.

## What a push may hold

| Limit | Value |
|---|---|
| A scan as sent | 64 MiB |
| A scan unpacked | 512 MiB |
| Nodes, edges | 500,000 and 2,000,000 |
| One text | 4 KiB |
| One list | 10,000 entries |
| One alert | 16 KiB |
| One push of alerts | 8 MiB, 1,000 alerts |
| Alerts of one token | 2,000 and 8 MiB a minute |
| Pushes of one token on their way at once | one scan and one of alerts |
| Arrival | 10 seconds to start, then at least 16 KiB a second, 5 minutes in all |

A value that is too long, such as a list of thousands of published ports, is cut
to fit by the Kestrel that pushes, with a warning in the scan that names the
resource and the property. The scan is then incomplete.

The whole push is refused when anything in it is wrong: an unknown field, type or
property, a time more than two minutes ahead of the hub's clock, an id that
belongs to another kind of source, or a source that is not the token's. A scan
taken before one the hub already has from that source is refused too (status
409); check the clock of the host if that happens to every push. The hub does not
take findings from a host; it judges what was scanned with its own rules
(`--rules`).

A push that is refused, too large or not stored is shown in its workspace with
the reason, and the result there is not complete, until a push of the same kind
from that source gets through. `kestrel forget` removes the note with the source.

## How old a result is

An evaluation does not change by being read, but what it says about its age does:
once a source has not been scanned for 7 days, the dashboard says how long it has
been and does not call the result complete.

## Memory, disk and failures

A push waits in a file beside the database until all of it has arrived; the file
has no name and goes when the push is done. At most 32 wait at once. Two are then
read at once and two workspaces evaluated at once; one workspace is never
evaluated twice at the same time. Size the machine for the largest workspace: a
scan is held in memory while it is read, and every scan of a workspace while it
is judged and shown.

An evaluation that fails, because the database is busy or the disk full, is tried
again after a short and then longer waits, and the dashboard says meanwhile that
what it shows is older than what was pushed. If the hub stops while judging a
workspace, for want of memory or because it was killed, it does not start that
evaluation again by itself at the next start. The dashboard and the log say so.
The next push to the workspace tries again, as does a restart after `kestrel
forget` has removed a source from it.

## Backup

Everything is in the database file: scans, findings, alerts, users and token
hashes. While the hub runs, copy it with SQLite, not with `cp`, which can miss
what is still in the `-wal` file:

```sh
sqlite3 /var/lib/kestrel/hub.db ".backup '/backup/hub.db'"
```

Or stop the hub and copy `hub.db` together with `hub.db-wal` if it is there. To
restore, stop the hub, put the file back, remove any `-wal` and `-shm` files left
beside it, and make sure it is a regular file owned by the user that runs the
hub. A copy holds the map of your weak points and the password hashes: protect it
like the original.

The hub keeps the newest 5 scans of each source, 20 evaluations of each workspace
and 100,000 alerts of each workspace. When the alerts are full, the sources that
have more than an equal part lose their oldest ones; a source that floods does
not push out the alerts of the others.

This version of Kestrel changes a database of an earlier one when it first opens
it. An earlier version does not open it afterwards, so back it up before an
upgrade.

## What it does not do

- No single sign-on, second factor or password reset for dashboard users. Put a
  proxy with these in front if you need them.
- No roles between viewer and admin, and no admin of one workspace only.
- No record of who read what. Failed sign-ins and refused pushes are logged.
- No list of open sessions; changing a password ends a user's sessions.
- A source that stops reporting stays, and is marked after 7 days, until
  `kestrel forget KIND:ID --workspace W --db …` removes it on the hub. Revoke its
  token too, or its next push brings it back.
- One hub process for one database. The limits on failed attempts and the queue
  of evaluations are in memory and start afresh with the hub.
- The hub does not scan, and it can not tell a host to scan.
- A token proves which source is pushing, not that what it says is true. A host
  that is taken over can report anything about itself.
