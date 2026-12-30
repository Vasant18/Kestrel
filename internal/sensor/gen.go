// Package sensor watches program starts in containers with eBPF and raises
// alerts that carry the exposure of the container they came from.
package sensor

// The generated object and Go file are committed; build/Dockerfile.bpf holds
// the compiler used to rebuild them.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -tags linux exec ./bpf/exec.c -- -I./bpf
