#!/bin/sh
# Runs the test lab inside a privileged Docker-in-Docker container, so the weak
# containers are not published on this machine and Kestrel sees only them.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$dir")
name=kestrel-lab
network=kestrel-lab-net

inside() { docker exec "$name" "$@"; }

build() {
	arch=$(docker version --format '{{.Server.Arch}}')
	CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C "$root" build -trimpath -o bin/kestrel-linux ./cmd/kestrel
	docker cp "$root/bin/kestrel-linux" "$name:/usr/local/bin/kestrel"
}

up() {
	docker build -q -t kestrel-lab:local "$dir"
	docker network inspect "$network" >/dev/null 2>&1 || docker network create "$network" >/dev/null
	# Only the dashboard is published, and only to this machine.
	docker run -d --name "$name" --privileged --network "$network" \
		-p 127.0.0.1:8080:8080 -v kestrel-lab-trivy:/root/.cache/trivy \
		kestrel-lab:local dockerd --host=unix:///var/run/docker.sock >/dev/null
	tries=0
	until inside docker info >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -ge 60 ]; then
			echo "lab: the inner Docker daemon did not start; see: docker logs $name" >&2
			exit 1
		fi
		sleep 1
	done
	inside sh -c 'mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing'
	docker cp "$dir/docker-compose.lab.yml" "$name:/work/docker-compose.lab.yml"
	inside docker compose -f /work/docker-compose.lab.yml up -d
	build
}

case "${1:-}" in
up) up ;;
build) build ;;
kestrel)
	shift
	inside kestrel "$@"
	;;
exec)
	# exec <lab container> <command...>
	shift
	inside docker exec "$@"
	;;
events)
	# Does in vuln-web what the runtime rules are there for: a shell, a read of
	# /etc/shadow, and a request to the metadata address, which answers nobody
	# here. Start "kestrel watch" first.
	inside docker exec vuln-web sh -c \
		'cat /etc/shadow >/dev/null; curl -s -m 2 -o /dev/null http://169.254.169.254/latest/meta-data/ || true'
	;;
down)
	docker rm -f -v "$name" >/dev/null 2>&1 || true
	docker network rm "$network" >/dev/null 2>&1 || true
	;;
*)
	echo "usage: $0 up | build | kestrel <args> | exec <container> <command> | events | down" >&2
	exit 2
	;;
esac
