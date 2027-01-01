# Runtime sensor

`kestrel watch` reads kernel events with eBPF, judges them against the runtime
rules, and adds what the last scan knew about the container. It can kill the
process for rules you name.

## What is read

| Event | Kernel hook | Attached when | Kept |
|---|---|---|---|
| Program start | `sched_process_exec` | a rule has `match_binaries` and no other event | program path, process name |
| Connection | `sys_enter_connect` | a connect rule is loaded | IPv4 or IPv6 address and port; IPv4 through an IPv6 socket is reported as IPv4 |
| Opened file | `sys_enter_openat`, `sys_enter_openat2`, and `sys_enter_open` on x86-64 | a file rule is loaded | the path as the program gave it |
| Connection to a socket file | `sys_enter_connect` | a file rule names a `.sock` path or a path under `/run` or `/var/run` | the path, judged by the file rules |

Every event also has the pid, parent pid, uid, cgroup and process name. File
contents, arguments and data sent are never read.

The kernel drops an opened file unless the first 16 bytes of its path fit the
fixed start of a file rule. `//` and `/./` are removed first, a path with `..` is
passed on and cleaned later, and a relative path is compared by its last part.
The full pattern is then checked outside the kernel.

In a pattern `*` can end a name or stand for one directory. Of
`/home/*/.ssh/id_rsa` the kernel compares `/home/` and the last part, `id_rsa`.
A pattern with a `*` in both places, such as `/home/*/.ssh/*`, leaves only
`/home/` to compare, so every file opened there is passed on, which costs time on
a busy host. A pattern that would pass every file, such as `/*` or `/*/key`, is
refused: it has to start with the name of a directory.

Events go through one 1 MiB ring buffer. Events that did not fit, and paths or
addresses the kernel could not read from the process, are counted and reported.

## What is judged

One alert for the same rule, container and program, file or address (and the same
kill outcome) in 10 seconds, and at most 20 alerts a minute for one rule from one container.

| Rule | Severity | Raised by | Left out |
|---|---|---|---|
| RT-001 | HIGH | a shell starts | |
| RT-002 | HIGH | `curl`, `wget`, `nc`, `ncat`, `nmap`, `socat` start | |
| RT-003 | CRITICAL | a package manager starts | |
| RT-010 | HIGH | `/etc/shadow` or `/etc/gshadow` opened | login and account programs |
| RT-011 | HIGH | a private key or `authorized_keys` in `.ssh` of root or of a user under `/home` opened | SSH programs |
| RT-012 | HIGH | an AWS, Azure, Google Cloud, Kubernetes or Docker credential file of root or of a user under `/home` opened | only shells and file tools are reported |
| RT-013 | HIGH | a service account or workload identity token opened | only shells and file tools are reported |
| RT-014 | HIGH | a Docker, containerd, CRI-O or Podman socket used | the runtimes, and agents that watch containers |
| RT-015 | HIGH | `core_pattern`, `modprobe`, `sysrq-trigger`, `kcore` or `uevent_helper` of the kernel opened | |
| RT-016 | HIGH | `insmod`, `modprobe`, `rmmod` start | |
| RT-017 | HIGH | `nsenter`, `unshare` start | |
| RT-018 | MEDIUM | `telnet`, `netcat`, `nc.openbsd`, `nc.traditional`, `cryptcat`, `mkfifo` start | |
| RT-020 | HIGH | a shell or download tool connects to the instance metadata address, port 80 | |
| RT-021 | MEDIUM | any other program does | cloud agents, by name |
| RT-022 | MEDIUM | a connection to a public address on a port mining pools use | private addresses |
| RT-023 | CRITICAL | a shell connects to a public address | private addresses |

The credential endpoints of ECS tasks and EKS Pod Identity are not reported: they
are how an application there is meant to get its credentials.

## Killing a process

Off unless a rule is named. For a match of a named rule the process is sent
`SIGKILL` when all of this holds:

- it is in an identified container, not Kestrel's own, and it is not PID 1;
- Kestrel can see it in its own PID namespace;
- after it is held by a pidfd, `/proc` shows the start time, cgroup and container
  of the event, and mounts that are neither Kestrel's nor the host's.

The alert's `action` is `killed`, `gone` (it had ended), or `not killed:` and why.
A repeat inside the 10 second window is still killed. A start that is counted as
the container's healthcheck is not; the first one Kestrel sees can not be told
from any other program and is killed. A kill comes after the program has started,
the file is being opened or the connection has begun, so it limits damage and does
not prevent it.

It needs Linux 5.3 or newer and root with `CAP_KILL` and `CAP_SYS_PTRACE`. In a
container, Kestrel has to see the processes it should kill: run it with
`--pid=host --cgroupns=host`.

## Blast radius

Besides what the container itself has (`INTERNET_EXPOSED`, `ROOT`, `PRIVILEGED`,
`SENSITIVE_MOUNT`, `SECRETS_IN_ENV`, CVEs), from the graph of the last scan:

| Tag | Meaning |
|---|---|
| `CAN_REACH_DATA` | through identities it can hold it can read a bucket, database, queue or secret store, or reaches classified data |
| `CAN_ADMIN_ACCOUNT` | one of those identities administers an account or cluster |
| `CAN_ESCAPE_TO_HOST` | its settings let it take over its machine |

"Can hold" follows `RUNS_AS`, `CAN_ASSUME`, `CAN_ESCAPE`, keys found in variables,
and the machine's identity where the metadata service gives it to containers. A
link that depends on a policy condition counts.

In Kubernetes the containers of a workload are joined to it by their ids from the
last scan. A container started since then is `NOT_IN_LAST_SCAN` until the next one.

## Not covered or only approximated

- Files and connections made through `io_uring`, and by 32-bit programs on a
  64-bit kernel, are not seen.
- UDP sent without `connect` is not seen.
- A file reached through a symbolic link, a hard link, another mount or
  `/proc/<pid>/root` has another name and does not match.
- The path and address are read when the call starts. The program can change them
  afterwards, and one in memory that is not loaded yet can not be read; that is
  counted.
- A file opened by a relative name is matched by its last part only, so a file
  with the same name in another directory matches too.
- Home directories other than `/root` and `/home/<user>` are not named by the
  built-in rules.
- Process names are cut at 15 characters and a process can change its own. The
  programs a rule leaves out can be imitated.
- A process in a time namespace with an offset is not killed, because its start
  time does not compare.

## Requirements and testing

Linux 5.8 or newer with BTF, cgroup v2, and root or `CAP_BPF` and `CAP_PERFMON`.
x86-64 and arm64. The kernel's tracefs has to be mounted at
`/sys/kernel/tracing`, as it is on a normal host.

Tested on arm64 with a 7.0 kernel: the four programs, the kernel's path filter,
alerts for program starts, files, socket files and connections from containers,
kills for each kind, and a process outside a container that was left running. Not
tested on a real 5.8 kernel or on x86-64 hardware, and Kubernetes only with test
data.

The kernel tests are in `internal/sensor/live_linux_test.go`; they run only when
`KESTREL_SENSOR_LIVE` is set, in a disposable privileged Docker-in-Docker
container.
