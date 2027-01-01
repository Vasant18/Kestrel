#!/bin/sh
# Runs a throwaway Kubernetes cluster (k3s) in one privileged container, with a
# weak and a hardened workload, ways up through access control, a gateway, the
# admission webhook and an audit log. Only the API server is
# published, to this machine. Your own kubeconfig is never read or changed: the
# lab has its own, in a temporary directory.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$dir/../.." && pwd)
name=kestrel-kube-k3s
node_image=rancher/k3s:v1.34.1-k3s1
webhook_image=kestrel-kube-webhook:lab
port=8082
work=${TMPDIR:-/tmp}/kestrel-kube-lab
config=$work/kubeconfig

kube() { docker exec -i "$name" kubectl "$@"; }

wait_for() {
	what=$1
	shift
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -ge 120 ]; then
			echo "lab: $what did not happen; see: docker logs $name" >&2
			exit 1
		fi
		sleep 1
	done
}

build() {
	mkdir -p "$work"
	chmod 700 "$work"
	go -C "$root" build -trimpath -o "$work/kestrel" ./cmd/kestrel
}

# Kestrel as an image with nothing but the program, loaded into the cluster.
webhook_load() {
	arch=$(docker version --format '{{.Server.Arch}}')
	rm -rf "$work/image"
	mkdir -p "$work/image"
	CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C "$root" build -trimpath -o "$work/image/kestrel" ./cmd/kestrel
	printf 'FROM scratch\nCOPY kestrel /kestrel\nENTRYPOINT ["/kestrel"]\n' >"$work/image/Dockerfile"
	docker build -q -t "$webhook_image" "$work/image" >/dev/null
	docker save "$webhook_image" | docker exec -i "$name" ctr -n k8s.io images import - >/dev/null
}

cluster_id() { kube get namespace kube-system -o 'jsonpath={.metadata.uid}'; }

# webhook warn|deny installs it, or changes its mode, with the manifest Kestrel
# prints.
webhook() {
	mode=${1:-warn}
	build
	webhook_load
	"$work/kestrel" admission --manifest --mode "$mode" --cluster "$(cluster_id)" \
		--image "docker.io/library/$webhook_image" 2>/dev/null | kube apply -f -
	kube -n kestrel-system rollout restart deployment/kestrel-admission >/dev/null
	kube -n kestrel-system rollout status deployment/kestrel-admission --timeout=120s
}

# owners gives the webhook exceptions for two privileged workloads, then creates
# them, and a pod that only claims to belong to one of them.
owners() {
	webhook deny >/dev/null
	cid=$(cluster_id)
	printf 'extends: builtin\nexceptions:\n' >"$work/rules.yaml"
	for resource in daemonset/node-agent deployment/builder; do
		printf '  - {rule: KUBE-WL-001, resource: "workload:kubernetes:%s/shop/%s", reason: lab}\n' "$cid" "$resource" >>"$work/rules.yaml"
	done
	kube -n kestrel-system create configmap kestrel-rules --from-file=rules.yaml=/dev/stdin --dry-run=client -o yaml <"$work/rules.yaml" | kube apply -f - >/dev/null
	kube -n kestrel-system patch deployment kestrel-admission --type=json -p '[
		{"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"rules","configMap":{"name":"kestrel-rules"}}},
		{"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"rules","mountPath":"/rules","readOnly":true}},
		{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--rules"},
		{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"/rules/rules.yaml"}]' >/dev/null
	kube -n kestrel-system rollout status deployment/kestrel-admission --timeout=120s >/dev/null
	sleep 3
	kube apply -f - <"$dir/manifests/owners.yaml"
	kube -n shop rollout status daemonset/node-agent --timeout=90s
	kube -n shop rollout status deployment/builder --timeout=90s
	uid=$(kube -n shop get daemonset node-agent -o 'jsonpath={.metadata.uid}')
	echo "== a pod that claims to belong to the daemon set"
	kube apply -f - <<POD || true
apiVersion: v1
kind: Pod
metadata:
  name: claimant
  namespace: shop
  ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: node-agent, uid: $uid, controller: true}]
spec:
  containers: [{name: c, image: "busybox:1.37", command: [sleep, "60"], securityContext: {privileged: true}}]
POD
}

up() {
	build
	mkdir -p "$work/audit"
	docker run -d --name "$name" --privileged --hostname kestrel-node \
		-p "127.0.0.1:$port:6443" \
		-v "$dir/audit-policy.yaml:/etc/kestrel-audit-policy.yaml:ro" \
		-v "$work/audit:/var/log/kestrel-audit" \
		"$node_image" server --disable=traefik --disable=metrics-server \
		--kube-apiserver-arg=audit-policy-file=/etc/kestrel-audit-policy.yaml \
		--kube-apiserver-arg=audit-log-path=/var/log/kestrel-audit/audit.log >/dev/null
	wait_for "the cluster starting" kube get serviceaccount default
	wait_for "the node getting ready" sh -c "docker exec $name kubectl get nodes | grep -q ' Ready'"
	(umask 077 && docker exec "$name" cat /etc/rancher/k3s/k3s.yaml |
		sed "s|https://127.0.0.1:6443|https://127.0.0.1:$port|" >"$config")
	kube apply -f - <"$dir/manifests/weak.yaml"
	kube apply -f - <"$dir/manifests/safe.yaml"
	kube apply -f - <"$dir/manifests/access.yaml"
	kube apply -f - <"$dir/manifests/gateway.yaml"
	kube wait --for=condition=Established --timeout=60s \
		crd/gateways.gateway.networking.k8s.io crd/httproutes.gateway.networking.k8s.io crd/referencegrants.gateway.networking.k8s.io
	# The paths of a new definition are served a moment after it is established.
	wait_for "the gateway API being served" kube get referencegrants.gateway.networking.k8s.io -A
	kube apply -f - <"$dir/manifests/routes.yaml"
	kube -n shop rollout status deployment/web --timeout=180s
	kube -n safe rollout status deployment/api --timeout=180s
	kube -n behind rollout status deployment/app --timeout=180s
	kube -n ci wait --for=condition=Ready --timeout=180s pod/runner pod/log-reader
	kube -n cloud wait --for=condition=Ready --timeout=180s pod/upload
	echo "lab: up. Scan it with: $0 scan"
}

# reader makes a kubeconfig that has only the ClusterRole Kestrel prints, less
# the resources named, to see what a scan says without them.
reader() {
	role=$("$work/kestrel" permissions kubernetes)
	for resource in "$@"; do
		role=$(printf '%s\n' "$role" | sed "/^ *resources:/ s/\([[ ]\)$resource\([],]\)/\1none-$resource\2/")
	done
	printf '%s\n' "$role" | kube apply -f - >/dev/null
	kube create serviceaccount kestrel-read -n default --dry-run=client -o yaml | kube apply -f - >/dev/null
	kube create clusterrolebinding kestrel-read --clusterrole=kestrel-read --serviceaccount=default:kestrel-read \
		--dry-run=client -o yaml | kube apply -f - >/dev/null
	token=$(kube create token kestrel-read -n default)
	ca=$(sed -n 's/^ *certificate-authority-data: //p' "$config")
	(umask 077 && cat >"$work/reader" <<CONFIG
apiVersion: v1
kind: Config
current-context: reader
clusters:
- name: lab
  cluster: {server: "https://127.0.0.1:$port", certificate-authority-data: $ca}
users:
- name: reader
  user: {token: $token}
contexts:
- name: reader
  context: {cluster: lab, user: reader}
CONFIG
	)
}

# try creates a weak and a hardened pod, to see what the webhook says about each.
try() {
	for pod in bad good; do
		echo "== admission-$pod"
		kube apply -f - <"$dir/manifests/admission-$pod.yaml" || true
	done
	kube delete --ignore-not-found --now -f - <"$dir/manifests/admission-bad.yaml"
	kube delete --ignore-not-found --now -f - <"$dir/manifests/admission-good.yaml"
}

scan() {
	"$work/kestrel" scan kubernetes --kubeconfig "$config" --db "$work/kestrel.db" --skip-cve "$@"
}

case "${1:-}" in
up) up ;;
build) build ;;
scan)
	shift
	scan "$@"
	;;
scan-as-reader)
	# Resources to take out of the role come as LAB_WITHOUT="pods serviceaccounts".
	shift
	reader ${LAB_WITHOUT:-}
	rm -f "$work/reader.db"*
	"$work/kestrel" scan kubernetes --kubeconfig "$work/reader" --db "$work/reader.db" --skip-cve "$@"
	;;
webhook) webhook "${2:-warn}" ;;
try) try ;;
watch)
	shift
	"$work/kestrel" watch kubernetes --audit-log "$work/audit/audit.log" --db "$work/kestrel.db" "$@"
	;;
owners) owners ;;
kubectl)
	shift
	kube "$@"
	;;
down)
	docker rm -f -v "$name" >/dev/null 2>&1 || true
	docker image rm "$webhook_image" >/dev/null 2>&1 || true
	rm -rf "$work"
	;;
*)
	echo "usage: $0 up | scan [flags] | scan-as-reader [flags] | webhook warn|deny | try | owners | watch [--once] | kubectl <args> | down" >&2
	exit 2
	;;
esac
