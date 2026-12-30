# Contributing

Go 1.27 or newer. Docker is needed for the lab and for rebuilding the kernel
program.

```sh
make build      # bin/kestrel
make test
make vet        # gofmt, and go vet for Linux and the local system
make generate   # rebuild the eBPF object in a container
```

- `docs/architecture.md` lists the packages, what each may import, and the
  invariants. A change to an invariant needs a test that fails without it.
- The compiled eBPF object is committed. After editing anything in
  `internal/sensor/bpf/`, run `make generate` and commit the result.
- Try a change end to end in the lab: `./lab/lab.sh up`,
  `./lab/lab.sh kestrel scan`, `./lab/lab.sh down`. The lab's weak containers
  run inside Docker-in-Docker, so nothing weak is published on your machine.
- Report security problems as `SECURITY.md` describes, not as issues.
