// Package sensor watches program starts, connections and opened files in
// containers with eBPF, raises alerts that carry the exposure of the container
// they came from, and kills the process where a rule is named for that.
package sensor

// The generated object and Go file are committed; build/Dockerfile.bpf holds
// the compiler used to rebuild them.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -tags linux sensor ./bpf/sensor.c -- -I./bpf
