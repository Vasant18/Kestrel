# Kubernetes coverage

`kestrel scan kubernetes` reads one cluster. It only reads. The list of requests
it can send is in `internal/kube/ops.go`; every one is a `GET`, and a request
that is not on the list, or whose method, host, path, query or `Accept` header
differ, is not sent.

It has been run against k3s 1.34 (`lab/kubernetes`): a scan with a client
certificate and with a token that has only the role below; the admission webhook
in both modes, installed by the manifest `kestrel admission` prints; and
`kestrel watch kubernetes` on the audit log of that cluster. The Gateway API
there was a set of bare definitions, with reference grants served at `v1beta1`
only, and no controller. It has not been run against EKS, AKS, GKE or OpenShift.
What is read of those is tested against documented object forms, served by a
local test server.

## Sign-in

The first of these that is configured is used.

| Order | Credential | Settings |
|---|---|---|
| 1 | `--kubeconfig FILE` | |
| 2 | `KUBECONFIG` | several files are merged; the first to name something wins |
| 3 | The service account of the pod | `KUBERNETES_SERVICE_HOST`; not used when `--context` is given |
| 4 | `~/.kube/config` | |

From a kubeconfig: a client certificate, a token, a token file (which wins over a
token) or an exec plugin. An exec plugin is the program the kubeconfig names,
with its arguments and variables, run as `kubectl` runs it. Only its name is
shown. One that needs a terminal is refused.

These are refused, with a message that says so:

- `insecure-skip-tls-verify` for a server that is not on this machine;
- a server that is not `https`, or an address with a user name or a query;
- `proxy-url` (`HTTPS_PROXY` is honoured), `as` and `as-groups`, `auth-provider`,
  user name and password.

## Smallest role

`kestrel permissions kubernetes` prints a `ClusterRole` made from the same list
as the requests: `list` on what is in the table below, and `get` on `/version`
and `/.well-known/openid-configuration`. It has no `secrets`, no `configmaps`, no
`nodes/proxy` and no write. In the lab a scan with it has no gap, and the server
refuses that account a secret.

`--secret-names` also needs `list secrets`. That right is also the right to read
their values, so the role shows it as a comment. Kestrel asks for them only as
`PartialObjectMetadataList`, with no other form accepted, and does not use an
answer in another form.

Every list has to answer as one: a `kind` that ends in `List`, with `items` (an
empty list of a Go server is `null`). Any other answer is a failure and a gap,
also with HTTP 200.

## What is read

| API group | Resources | For |
|---|---|---|
| core | namespaces | the cluster's id (the UID of `kube-system`), Pod Security labels |
| core | nodes, pods, serviceaccounts, persistentvolumes | machines, what runs, identities, volumes that are directories of a node |
| core | services | exposure |
| core, `--secret-names` | secrets | names and number per namespace |
| apps, batch | deployments, daemonsets, statefulsets, replicasets, jobs, cronjobs | workloads |
| networking.k8s.io | ingresses, networkpolicies | exposure, traffic inside |
| discovery.k8s.io | endpointslices | services without a selector |
| gateway.networking.k8s.io | gateways, httproutes, grpcroutes, tlsroutes, tcproutes, udproutes, referencegrants | exposure; a cluster without them is not a gap |
| rbac.authorization.k8s.io | roles, rolebindings, clusterroles, clusterrolebindings | access control |
| admissionregistration.k8s.io | validatingwebhookconfigurations, validatingadmissionpolicies and bindings | whether anything can refuse a pod |

When a cluster does not serve the `v1` of a list, older versions are asked in
turn, and there is "none" of a kind only when every version answers 404:

| Resource | Versions asked |
|---|---|
| gateways, httproutes | v1, v1beta1 |
| grpcroutes, tcproutes, udproutes | v1, v1alpha2 |
| tlsroutes | v1, v1alpha3, v1alpha2 |
| referencegrants | v1, v1beta1, v1alpha2 |
| validatingadmissionpolicies and bindings | v1, v1beta1 |

Each version is an entry of the list of operations. The role names a resource and
so covers all of them.

Annotations and `managedFields` are dropped while parsing, because `kubectl apply`
leaves a copy of an object, secrets included, in one annotation. Kept are only the
three annotations that name a cloud identity, the ones that make a load balancer
internal, the ingress class, and the AppArmor annotations. Config maps are not
read. The values of variables are held in memory to see which look like
credentials; only their names are kept.

## What becomes of it

| Object | Node | Id after `<type>:kubernetes:<cluster>` |
|---|---|---|
| cluster | `CLUSTER` | (nothing) |
| namespace | `NAMESPACE` | `/<namespace>` |
| node | `MACHINE` | `/node/<name>` |
| deployment, stateful set, daemon set, job, cron job, pod without an owner | `WORKLOAD` | `/<namespace>/<kind>/<name>` |
| service account | `IDENTITY` | `/<namespace>/serviceaccount/<name>` |
| user or group of a binding | `IDENTITY` | `/user/<name>`, `/group/<name>` |
| the secrets of a namespace | `SECRET_STORE` | `/<namespace>/secrets` |
| service of type LoadBalancer, ingress, gateway | `LOAD_BALANCER` | `/<namespace>/<kind>/<name>` |

A workload is judged on the pods that run, which can hold what a webhook added,
and on its template when none runs. A weakness of any container counts, init and
debugging containers too; a protection counts when all containers have it.

- `is_root` is unknown when neither the pod nor the container says who runs and
  nothing demands a user that is not root: the image decides.
- `container_ids` holds the ids of the containers of all pods of the workload, for
  the runtime sensor. It is left out when pods could not be read.
- A workload `RUNS_AS` its service account when a token for the API server is in
  a container, or a cloud identity is attached to it.
- A directory of the node that is mounted is a `HOST_PATH` of the cluster, not of
  one node. A volume claim bound to a `hostPath` or `local` volume counts.
- A node has `instance_id` from `spec.providerID` for AWS, Azure and Google
  Cloud, which joins it to the cloud's machine. The cluster has `endpoint`, the
  API host, unless it was reached on this machine or from inside.
- A service account has `oidc_subjects` for the issuer (when
  `/.well-known/openid-configuration` is readable and the issuer is a public
  `https` address), `endpoint:<API host>` for EKS Pod Identity, and
  `<project>.svc.id.goog` on GKE.

## Exposure

A workload is `internet_exposed` when something leads to it from outside the
cluster. The edge from the internet says `scope: network` unless the address is a
public one; what a cloud firewall lets through is settled when the cloud is
scanned too.

- A service of type `NodePort`, a `hostPort`, the declared ports of a pod on the
  node's network, and external addresses: an edge to the workload.
- A service of type `LoadBalancer`: a load balancer node with `ROUTES_TO`. It is
  not exposed when an annotation makes it internal, or when
  `loadBalancerSourceRanges` keeps part of the internet out. Without an address
  yet, its node ports count.
- Ingresses and Gateway API routes: the same, to the workloads behind the backend
  services. A route from another namespace needs the gateway to take it, and a
  backend in another namespace needs a `ReferenceGrant`. An ingress of class
  `alb` is internal unless it says `internet-facing`; class `gce-internal` is
  internal.
- A pod on the node's network with no declared port is unknown.

`network_policy` is true when a policy for incoming traffic selects the
workload's pods and none of those has a rule that lets everything in.

A volume claim, also that of a generic ephemeral volume, that is bound to a
`hostPath` or `local` volume counts as a directory of the node. When persistent
volumes can not be read, whether a workload with a claim mounts one is unknown.

## Access control

Roles, cluster roles, bindings and aggregation are evaluated, with the grants of
`system:serviceaccounts`, `system:serviceaccounts:<namespace>`,
`system:authenticated` and `system:unauthenticated` added to those they are about.

- `admin` and a `CONTROLS` edge: every verb on every resource for the whole
  cluster; binding the role `cluster-admin` and creating cluster role bindings;
  impersonating any user or group, the group `system:masters` by name, or a user
  or service account that is itself an administrator, named either way. Members
  of `system:masters` too.
- A known administrator has `escalates: false` and an empty `escalation`: there
  is nothing more to gain.
- `escalates`, with `escalation`: `wildcard`, `bind`, `escalate`, `impersonate`,
  `read-secrets`, `nodes-proxy`, `webhook-write`, `csr-approve`,
  `persistentvolume-create`; and `create-pods`, `pods-exec`, `token-create` and
  `impersonate` when there is a stronger identity in reach. Stronger means one
  that is an administrator, escalates, or holds a cloud identity. This is
  repeated until nothing more is found, so a chain of any length counts.
- `CAN_ASSUME`: creating pods or changing workloads in the namespace of a stronger
  account, running programs in its pods, creating its tokens, and `impersonate`.
- A cloud identity is one the service account names by annotation, or a token for
  AWS, Azure or Google that a pod has as a volume. A custom audience is not
  recognised.
- `CAN_READ`: the secrets of each namespace, or one edge to the cluster for all
  when there are more than 200. Written for users, groups, and service accounts
  that something holds or can become.

What can not be said is left out. When a list of access control can not be read,
only what was found is said. A right that is a way up only with a stronger
service account (creating pods or tokens, exec, impersonating accounts) is not
answered "no" unless service accounts and pods were read too, and a list of ways
that may lack one is left out. With service accounts refused, an account that
only a binding names is not in the graph at all.

Approximations: a chain through two impersonations is counted, although one
request can not make it. A right limited to named objects counts only where the
name is the point (impersonating, creating a token). Permissions of the node
authorizer and of webhook authorizers are not seen.

`k8s_admission` on the cluster is true when a namespace enforces `baseline` or
`restricted`, a validating webhook is asked about the creation of core `v1` pods,
or a validating admission policy about them has a binding that denies. Selectors
of namespaces and objects and the failure policy are not looked at, so a webhook
that covers one namespace, or that only warns, counts.

## What is judged

A in the table: also judged at admission.

| Rule | Severity | Finding | A | CIS Kubernetes 1.12.0 |
|---|---|---|---|---|
| KUBE-WL-001 | HIGH | Container is privileged | A | 5.2.2 |
| KUBE-WL-002 | HIGH | Pod shares the node's process namespace | A | 5.2.3 |
| KUBE-WL-003 | MEDIUM | Pod shares the node's IPC namespace | A | 5.2.4 |
| KUBE-WL-004 | MEDIUM | Pod uses the node's network | A | 5.2.5 |
| KUBE-WL-005 | HIGH | Container mounts a sensitive directory of the node | A | 5.2.11 |
| KUBE-WL-006 | MEDIUM | Pod mounts a directory of the node | A | 5.2.11 |
| KUBE-WL-007 | HIGH | Container adds a capability beyond the baseline standard | A | 5.2.9 |
| KUBE-WL-008 | MEDIUM | Container processes can gain more privileges | A | 5.2.6 |
| KUBE-WL-009 | MEDIUM | Container is set to run as root | A | 5.2.7 |
| KUBE-WL-010 | MEDIUM | Nothing keeps the container from running as root | A | 5.2.7 |
| KUBE-WL-011 | LOW | Container can open raw network sockets | A | 5.2.8 |
| KUBE-WL-012 | LOW | Container keeps its default capabilities | A | 5.2.9 |
| KUBE-WL-013 | MEDIUM | System calls are not filtered | A | 5.6.2 |
| KUBE-WL-014 | LOW | Root file system of a container can be written | A | 5.6.3 |
| KUBE-WL-015 | MEDIUM | Container takes a port of the node | A | 5.2.12 |
| KUBE-WL-016 | HIGH | Windows container runs as a host process | A | 5.2.10 |
| KUBE-WL-017 | MEDIUM | Pod loosens the protection of the kernel (AppArmor, SELinux, /proc, sysctls) | A | |
| KUBE-WL-018 | LOW | Probe or hook connects to another host | A | |
| KUBE-WL-019 | LOW | Container has no memory limit | A | |
| KUBE-WL-020 | LOW | Container has no CPU limit | | |
| KUBE-WL-021 | LOW | Container has no liveness or readiness probe | | |
| KUBE-WL-022 | MEDIUM | Image has no tag or the tag latest | A | |
| KUBE-WL-023 | HIGH | Credential is written into the pod specification | A | |
| KUBE-WL-024 | LOW | Secret is handed over in environment variables | A | 5.4.1 |
| KUBE-WL-025 | MEDIUM | Pod gets a token of the default service account | A | 5.1.5, 5.1.6 |
| KUBE-WL-026 | LOW | Workload is in the default namespace | A | 5.6.4 |
| KUBE-WL-027 | MEDIUM | Workload reachable from outside has no network policy | | 5.3.2 |
| KUBE-NS-001 | MEDIUM | Namespace has no default deny network policy | | 5.3.2 |
| KUBE-NS-002 | MEDIUM | Namespace enforces no Pod Security standard | | 5.2.1 |
| KUBE-CL-001 | MEDIUM | Nothing can refuse a dangerous pod | | 5.2.1 |
| KUBE-RBAC-001 | HIGH | Identity has full control of the cluster | | 5.1.1 |
| KUBE-RBAC-002 | CRITICAL | Callers that have not signed in have rights in the cluster | | |
| KUBE-RBAC-003 | HIGH | Every signed-in caller has rights beyond the defaults | | |
| KUBE-RBAC-004 | MEDIUM | Role with every verb on every resource | | 5.1.3 |
| KUBE-RBAC-005 | MEDIUM | Identity can read secrets | | 5.1.2 |
| KUBE-RBAC-006 | HIGH | Identity can give itself more rights | | 5.1.8 |
| KUBE-RBAC-007 | LOW | Identity can create pods | | 5.1.4 |
| KUBE-RBAC-008 | HIGH | Identity can reach the kubelet through the node proxy | | 5.1.10 |
| KUBE-RBAC-009 | HIGH | Identity can change admission webhooks | | 5.1.12 |
| KUBE-RBAC-010 | MEDIUM | Identity can create persistent volumes | | 5.1.9 |
| KUBE-RBAC-011 | HIGH | Identity can approve certificate requests | | 5.1.11 |
| KUBE-RBAC-012 | HIGH | Identity can create tokens of a stronger service account | | 5.1.13 |
| KUBE-RBAC-013 | MEDIUM | Default service account has rights | | 5.1.5 |
| KUBE-NET-001 | MEDIUM | Ingress or gateway is reachable without TLS | | |

The parts of Kubernetes itself are judged like any workload. The identity rules
leave out service accounts of `kube-system` and `system:` users and groups,
except the ones for callers that have not signed in or are merely signed in.

## Admission

The webhook judges Pods (with their debugging containers), Deployments,
StatefulSets, DaemonSets, ReplicaSets, ReplicationControllers, Jobs and CronJobs
with the rules marked A, on the same facts as a scan.

- `warn` allows and says what is wrong. `deny` refuses `HIGH` and above.
- On a change, `deny` refuses what the change adds: a rule that found nothing
  before, or a new thing that counts against it (another container, mount,
  capability, port or written credential, or another image in a container that
  is given too much). An object that is unchanged in this respect can still be
  updated, so that finalizers can be removed and controllers can work. A new pod
  or replica set of such a workload is a new object and is refused.
- A rule that needs what is not in the object (the image's user, what a volume
  claim is bound to) is not judged.
- Exceptions of the rules apply. A pod, replica set or job counts as part of its
  deployment, stateful set, daemon set or cron job only when the controller that
  makes it asks: `system:serviceaccount:kube-system:<name>-controller`, or
  `system:kube-controller-manager`. Anyone can write an owner into an object, so
  from anyone else the object is judged under its own name. An exception for a
  workload therefore does not cover a change someone makes to one of its pods.

Callers are not authenticated: the API server does not sign what it sends, and
the webhook takes a review from anyone who can reach it. It changes nothing and
needs no right, but the name of the asking user is only as good as the network
in front of it. A NetworkPolicy that lets in only the API server helps where its
address is known; the manifest lets any address reach port 8443.

Limits:

- A review is at most 8 MiB. An object may hold 300 containers of each kind, 500
  volumes, 1000 variables a container, 500 ports or mounts a container, and
  200,000 values in all. Over a limit, `deny` refuses and `warn` says that the
  object was not judged. This is an answer and not an HTTP error, which the
  failure policy would turn into letting the object in.
- Four reviews are judged at once, and two of more than 64 KiB are held at a
  time. One that gets no turn within 3 seconds is refused in `deny`, and let in
  with a warning in `warn`. Someone who can reach the webhook and sends slowly
  can so get large objects refused for as long as they keep it up.
- The number of connections is not limited.
- The manifest gives the webhook 256 MiB and sets `GOMEMLIMIT` to 200 MiB.

The manifest installs a webhook with `failurePolicy: Ignore`: when it is down,
everything is let in. `kube-system` and the webhook's own namespace are not
judged. The service account of the webhook has no rights and no token. The
manifest holds a new private key and a certificate that lasts one year. Nothing
renews it; install the manifest again. With your own `--tls-ca`, `--tls-cert` and
`--tls-key`, only certificates go into the configuration of the webhook, and the
manifest is refused unless the key is that of the certificate and the chain
verifies for the name of the service.

## Audit log

`kestrel watch kubernetes --audit-log FILE` follows a JSON-lines audit file of the
API server, through rotation. An action is `kubernetes:<verb> <resource>`, with
`/<subresource>` where there is one. Request and response bodies and query
strings are dropped. Only finished requests are events, and the start of an
`exec`, `attach`, `port-forward` or `proxy` session. The log does not name its
cluster; the cluster's id comes from the last scan or `--cluster`.

A line that is longer than 4 MiB or is not an audit event is dropped. While
following, the number of dropped lines is printed when the first is met and then
at most once a minute. With `--once` it is reported at the end. The file is
expected to have one writer.

## Not covered or approximated

- Kubelet, API server, etcd and file settings of the nodes (CIS sections 1 to 4).
- Config maps, custom resources, Istio and other meshes, ingress controllers'
  own configuration objects.
- Whether the network plugin enforces network policies. A policy that is there is
  taken to work.
- Egress rules of network policies, and rules that let in a wide range of senders.
- What a mutating webhook would add to a workload that has no pod yet.
- Second factors of users, and which workloads are AI services: PATH-011 and
  PATH-012 are not judged for a cluster's own users and workloads.
- Cloud firewalls in front of a load balancer, and whether an AWS network load
  balancer without annotations is internal.
- Workload identity links of EKS, AKS and GKE are written from their
  documentation; none has been seen to join against a real cloud.
- Lists end at 100,000 objects of a kind, and edges of access control at 200,000;
  reaching either is a warning.
