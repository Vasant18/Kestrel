VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    := $(shell git log -1 --format=%cI 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64

# Archives name root as the owner, not the account that built them.
TAR_OWNER := $(shell tar --version 2>/dev/null | grep -q GNU && echo --owner=root:0 --group=root:0 || echo --uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata)

.PHONY: build test vet generate lab-up lab-down dist docker clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kestrel ./cmd/kestrel

test:
	go test ./...

vet:
	test -z "$$(gofmt -l .)"
	go vet ./...
	GOOS=linux GOARCH=amd64 go vet ./...
	GOOS=linux GOARCH=arm64 go vet ./...

# Rebuilds the committed eBPF object in a container, so no local clang is needed.
generate:
	docker build -t kestrel-bpf -f build/Dockerfile.bpf build
	docker run --rm -v "$(CURDIR)":/src -w /src kestrel-bpf go generate ./internal/sensor/

lab-up:
	./lab/lab.sh up

lab-down:
	./lab/lab.sh down

dist:
	rm -rf dist
	mkdir -p dist
	set -e; for p in $(PLATFORMS); do \
		os=$${p%-*}; arch=$${p#*-}; dir=dist/$$p; \
		mkdir -p $$dir; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o $$dir/kestrel ./cmd/kestrel; \
		cp LICENSE README.md $$dir/; \
		COPYFILE_DISABLE=1 tar $(TAR_OWNER) -C $$dir -czf dist/kestrel-$(VERSION)-$$p.tar.gz kestrel LICENSE README.md; \
		rm -rf $$dir; \
	done
	cd dist && shasum -a 256 *.tar.gz > SHA256SUMS

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t kestrel:$(VERSION) .

clean:
	rm -rf bin dist
