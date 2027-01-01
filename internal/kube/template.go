package kube

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const maxTags = 50

// ErrNoPodTemplate says that an object holds no pods.
var ErrNoPodTemplate = errors.New("the object holds no pod template")

// Judged is a workload as a scan would see it: the WORKLOAD node, the nodes it
// points to and the edges between them.
type Judged struct {
	Node  model.Node
	Nodes []model.Node
	Edges []model.Edge
	// Items names, for each property of the node, the containers, mounts,
	// capabilities, variables or ports that count against it.
	Items map[string][]string
}

// workloadObject is one workload and the pods it owns.
type workloadObject struct {
	kind     string // Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod …
	meta     meta
	template podTemplate
	pods     []pod
	podsRead bool // the pods of the cluster were listed
	replicas *int
}

func (w *workloadObject) id(cluster string) string {
	return model.ResourceID(model.NodeWorkload, model.SourceKubernetes,
		cluster+"/"+w.meta.Namespace+"/"+strings.ToLower(w.kind)+"/"+w.meta.Name)
}

// specs returns what is judged: the pods that run, which may hold what was added
// after the template, and without any the template itself.
func (w *workloadObject) specs() []spec {
	var out []spec
	for i := range w.pods {
		if p := &w.pods[i]; p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
			out = append(out, spec{&p.Spec, &p.Metadata})
		}
	}
	if len(out) == 0 {
		out = []spec{{&w.template.Spec, &w.template.Metadata}}
	}
	return out
}

func (w *workloadObject) batch() bool { return w.kind == "Job" || w.kind == "CronJob" }

func (w *workloadObject) account() string {
	for _, s := range w.specs() {
		if s.pod.Account != "" {
			return s.pod.Account
		}
	}
	return "default"
}

// tokenMounted says whether a container gets a token for the API server. fromAccount
// is what the service account says, and known that it was read.
func tokenMounted(specs []spec, fromAccount *bool, known bool) (mounted, sure bool) {
	sure = true
	for _, s := range specs {
		switch {
		case slices.ContainsFunc(s.pod.Volumes, func(v volume) bool { return v.apiToken }):
			return true, true
		case s.pod.Automount != nil:
			mounted = mounted || *s.pod.Automount
		case known:
			mounted = mounted || fromAccount == nil || *fromAccount
		default:
			sure = false
		}
	}
	return mounted, sure || mounted
}

// describe adds the workload and what its own settings show. What it takes other
// objects to know is added by the scan. claims gives the directory of a node
// behind a volume claim of the namespace, and volumesRead that the volumes of
// the cluster were listed, without which a claim may be such a directory.
func describe(b *model.Builder, cluster string, w *workloadObject, claims map[string]string, volumesRead bool) (string, *facts) {
	id := w.id(cluster)
	specs := w.specs()
	f := newFacts()
	for _, s := range specs {
		f.add(s, w.batch())
	}

	account := w.account()
	props := map[string]any{
		model.PropProvider:           model.SourceKubernetes,
		model.PropAccount:            cluster,
		model.PropNativeType:         w.kind,
		model.PropKubeNamespace:      w.meta.Namespace,
		model.PropKubeSystem:         w.meta.Namespace == "kube-system",
		model.PropKubeServiceAccount: account,
		model.PropKubeDefaultAccount: account == "default",
		model.PropTags:               tags(w.meta.Labels),
	}
	f.properties(props, w.batch())
	for _, c := range w.template.Spec.Containers {
		if c.Image != "" {
			props[model.PropImage] = model.Short(c.Image, 500)
			break
		}
	}
	if w.meta.Created != "" {
		if t, ok := model.Time(map[string]any{"": w.meta.Created}, ""); ok {
			props[model.PropCreatedAt] = model.FormatTime(t)
		}
	}
	if w.replicas != nil {
		props[model.PropKubeReplicas] = *w.replicas
	}
	if mounted, sure := tokenMounted(specs, nil, false); sure {
		props[model.PropKubeTokenMounted] = mounted
	}
	if w.podsRead {
		props[model.PropContainerIDs] = containerIDs(w.pods)
		props[model.PropRunning] = slices.ContainsFunc(w.pods, func(p pod) bool { return p.Status.Phase == "Running" })
	}
	mounts := hostMounts(specs, claims)
	if f.containers > 0 {
		claim, directory := claimed(specs, claims)
		unknown := claim && !volumesRead
		sensitive := slices.ContainsFunc(mounts, func(m hostMount) bool {
			return workload.SensitiveReason(m.source, m.write) != ""
		})
		if sensitive || !unknown {
			props[model.PropKubeSensitivePath] = sensitive
		}
		for _, m := range mounts {
			access := " read-only "
			if m.write {
				access = " writable "
			}
			for _, by := range m.by {
				f.offend(model.PropKubeHostPath, m.source+access+by)
				if workload.SensitiveReason(m.source, m.write) != "" {
					f.offend(model.PropKubeSensitivePath, m.source+access+by)
				}
			}
		}
		switch {
		case directory || f.hostPath:
			props[model.PropKubeHostPath] = true
		case unknown:
			delete(props, model.PropKubeHostPath)
		}
		props[model.PropKubeLiteralSecret] = len(classify.Variables(sorted(f.env))) > 0
	}
	b.Add(model.Node{ID: id, Type: model.NodeWorkload, Label: w.meta.Namespace + "/" + w.meta.Name, Properties: props})

	for _, m := range mounts {
		workload.AddMount(b, id, cluster, m.source, m.target, m.write)
	}
	f.addSecrets(b, id)
	return id, f
}

func tags(labels map[string]string) []string {
	out := make([]string, 0, len(labels))
	for k, v := range labels {
		out = append(out, model.Short(k, 200)+"="+model.Short(v, 200))
	}
	slices.Sort(out)
	return out[:min(len(out), maxTags)]
}

// containerIDs returns the full ids of the containers of the pods, which is how
// an event of the kernel finds its workload.
func containerIDs(pods []pod) []string {
	out := []string{}
	for _, p := range pods {
		for _, list := range [][]containerStatus{p.Status.Regular, p.Status.Init, p.Status.Ephemeral} {
			for _, s := range list {
				if id := containerID(s.ContainerID); id != "" {
					out = append(out, id)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// containerID takes "containerd://<id>" and returns the id, or "".
func containerID(reference string) string {
	for _, prefix := range []string{"containerd://", "cri-o://", "docker://"} {
		if id, ok := strings.CutPrefix(reference, prefix); ok {
			reference = id
			break
		}
	}
	if !isHex64(reference) {
		return ""
	}
	return reference
}

func isHex64(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

// image is one image a workload runs.
type image struct {
	node, reference, id string // id is set for an image without a manifest digest
}

// resolveImage finds the digest of a container's image, in the reference itself
// or in what the node says it pulled.
func resolveImage(reference, pulled string) (image, bool) {
	if _, digest := imageTag(reference); validDigest(digest) {
		return image{node: model.ImageNodeID(digest), reference: reference}, true
	}
	if _, rest, ok := strings.Cut(pulled, "://"); ok {
		pulled = rest
	}
	if name, digest, ok := strings.Cut(pulled, "@"); ok && name != "" && validDigest(digest) {
		return image{node: model.ImageNodeID(digest), reference: model.Short(pulled, 500)}, true
	}
	if validDigest(pulled) {
		return image{node: model.LocalImageNodeID(pulled), reference: reference, id: pulled}, true
	}
	return image{}, false
}

func validDigest(d string) bool {
	hex, ok := strings.CutPrefix(d, "sha256:")
	return ok && isHex64(hex)
}

// linkImages adds USES_IMAGE for every image whose digest is known.
func linkImages(b *model.Builder, node string, w *workloadObject) {
	found := map[string]image{}
	add := func(containers []container, statuses []containerStatus) {
		for _, c := range containers {
			pulled := ""
			for _, s := range statuses {
				if s.Name == c.Name {
					pulled = s.ImageID
				}
			}
			if i, ok := resolveImage(model.Short(c.Image, 500), pulled); ok {
				if old, seen := found[i.node]; !seen || i.reference < old.reference {
					found[i.node] = i
				}
			}
		}
	}
	for _, p := range w.pods {
		if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		add(p.Spec.Containers, p.Status.Regular)
		add(p.Spec.Init, p.Status.Init)
	}
	if len(w.pods) == 0 {
		add(w.template.Spec.Containers, nil)
		add(w.template.Spec.Init, nil)
	}
	for _, id := range slices.Sorted(maps.Keys(found)) {
		i := found[id]
		props := map[string]any{model.PropImage: i.reference}
		if i.id != "" {
			props[model.PropImageID] = i.id
		}
		b.Add(model.Node{ID: id, Type: model.NodeImage, Label: i.reference, Properties: props})
		b.Link(node, model.EdgeUsesImage, id, nil)
	}
}

// The controllers of Kubernetes that make objects for others, by the kind of
// the owner. Each signs in as its own service account, or all of them as the
// controller manager.
var controllers = map[string]string{
	"Deployment": "deployment-controller", "ReplicaSet": "replicaset-controller",
	"ReplicationController": "replication-controller", "DaemonSet": "daemon-set-controller",
	"StatefulSet": "statefulset-controller", "Job": "job-controller", "CronJob": "cronjob-controller",
}

// madeBy reports whether whoever asks is the controller of the owner. Anyone can
// write an owner into an object, so the claim of anyone else counts for nothing.
func madeBy(user, ownerKind string) bool {
	name, ok := controllers[ownerKind]
	return ok && (user == accountUserPrefix+"kube-system:"+name || user == "system:kube-controller-manager")
}

// standsFor names the workload a new object belongs to, as a scan would, so that
// an exception for a deployment also covers the replica sets and pods it makes.
// The job of a cron job can not be told from its pod, which stays a job.
func standsFor(kind, user string, m meta) (string, string) {
	o, ok := controllerOf(&m)
	if !ok || !madeBy(user, o.Kind) {
		return kind, m.Name
	}
	switch {
	case kind == "ReplicaSet" && o.Kind == "Deployment", kind == "Job" && o.Kind == "CronJob":
		return o.Kind, o.Name
	case kind == "Pod" && o.Kind == "ReplicaSet":
		if base, ok := strings.CutSuffix(o.Name, "-"+m.Labels["pod-template-hash"]); ok && base != "" {
			return "Deployment", base
		}
		return o.Kind, o.Name
	case kind == "Pod" && o.Kind != "Deployment" && o.Kind != "CronJob":
		return o.Kind, o.Name
	}
	return kind, m.Name
}

// Template turns the object of an admission request into what a scan would see
// of the workload it creates, so that both are judged on the same facts. cluster
// may be empty. namespace is used when the object names none. user is who asks
// to have the object: its owner counts only when that is the owner's controller.
func Template(cluster, namespace, user string, object []byte) (Judged, error) {
	var head struct {
		Kind     string `json:"kind"`
		Metadata struct {
			meta
			GenerateName string `json:"generateName"`
		} `json:"metadata"`
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(object, &head); err != nil || head.Kind == "" {
		return Judged{}, errors.New("the object can not be read")
	}
	w := workloadObject{kind: head.Kind, meta: head.Metadata.meta}
	w.meta.Name = model.Short(cmp.Or(w.meta.Name, head.Metadata.GenerateName), 253)
	w.meta.Namespace = model.Short(cmp.Or(w.meta.Namespace, namespace, "default"), 253)

	var err error
	switch head.Kind {
	case "Pod":
		err = json.Unmarshal(head.Spec, &w.template.Spec)
		w.template.Metadata = w.meta
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		var s struct {
			Template *podTemplate `json:"template"`
		}
		if err = json.Unmarshal(head.Spec, &s); err == nil && s.Template != nil {
			w.template = *s.Template
		}
	case "CronJob":
		var s cronJob
		if err = json.Unmarshal(head.Spec, &s.Spec); err == nil {
			w.template = s.Spec.Job.Spec.Template
		}
	default:
		return Judged{}, ErrNoPodTemplate
	}
	if err != nil {
		return Judged{}, errors.New("the pod template can not be read")
	}
	if err == nil {
		w.kind, w.meta.Name = standsFor(w.kind, user, w.meta)
	}
	if len(w.template.Spec.Containers) == 0 {
		return Judged{}, errors.New("the pod template has no container")
	}

	b := model.NewBuilder()
	// Which volumes a claim is bound to is not in the object.
	id, f := describe(b, cluster, &w, nil, false)
	node, _ := b.Node(id)
	out := Judged{Node: node, Edges: b.Edges(), Items: map[string][]string{}}
	for property, things := range f.items {
		out.Items[property] = sorted(things)
	}
	for _, n := range b.Nodes() {
		if n.ID != id {
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out, nil
}
