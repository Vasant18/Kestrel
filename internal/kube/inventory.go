package kube

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxSecretNames = 100
	enforceLabel   = "pod-security.kubernetes.io/enforce"
	enforceNone    = "none"
)

func (s *scanner) clusterNode() string {
	return model.ResourceID(model.NodeCluster, model.SourceKubernetes, s.cluster)
}

func (s *scanner) namespaceNode(namespace string) string {
	return model.ResourceID(model.NodeNamespace, model.SourceKubernetes, s.cluster+"/"+namespace)
}

func (s *scanner) props(native string) map[string]any {
	return map[string]any{
		model.PropProvider: model.SourceKubernetes, model.PropAccount: s.cluster, model.PropNativeType: native,
	}
}

// endpoint is the host of the API server as the outside knows it, or "" when the
// address means something else elsewhere: this machine, or a pod's own cluster.
func (s *scanner) endpoint() string {
	host := strings.ToLower(strings.TrimSuffix(s.c.session.server.Hostname(), "."))
	if s.c.session.inCluster || isLoopback(host) || host == "kubernetes" || strings.HasPrefix(host, "kubernetes.default") {
		return ""
	}
	return host
}

func (s *scanner) addCluster() {
	props := s.props("Cluster")
	if host := s.endpoint(); host != "" {
		props[model.PropEndpoint] = host
	}
	if s.l.version != "" {
		props[model.PropKubeVersion] = s.l.version
	}
	if can, known := s.canRefusePods(); known {
		props[model.PropKubeAdmission] = can
	}
	s.b.Add(model.Node{ID: s.clusterNode(), Type: model.NodeCluster, Label: s.c.session.label, Properties: props})
}

// refusesNewPods reports a rule under which the creation of a pod is looked at.
func refusesNewPods(r admissionRule) bool {
	return matches(r.Groups, "") && matches(r.Versions, "v1") && matches(r.Operations, "CREATE") &&
		(matches(r.Resources, "pods") || slices.Contains(r.Resources, "*/*"))
}

// canRefusePods says whether anything in the cluster can keep a pod from being
// created: Pod Security, a webhook asked about new pods, or an admission policy
// about them that a binding makes deny.
func (s *scanner) canRefusePods() (can, known bool) {
	for _, n := range s.l.namespaces {
		if level := n.Metadata.Labels[enforceLabel]; level == levelBaseline || level == levelRestricted {
			return true, true
		}
	}
	for _, w := range s.l.webhooks {
		for _, hook := range w.Webhooks {
			if slices.ContainsFunc(hook.Rules, refusesNewPods) {
				return true, true
			}
		}
	}
	denying := map[string]bool{}
	for _, b := range s.l.admitBindings {
		if slices.Contains(b.Spec.Actions, "Deny") {
			denying[b.Spec.Policy] = true
		}
	}
	for _, p := range s.l.admitPolicies {
		if denying[p.Metadata.Name] && slices.ContainsFunc(p.Spec.Match.Rules, refusesNewPods) {
			return true, true
		}
	}
	// Without the policies, a binding that denies may be about pods.
	return false, s.l.read["namespaces"] && s.l.read["validatingwebhooks"] && s.l.read["admissionbindings"] &&
		(len(denying) == 0 || s.l.read["admissionpolicies"])
}

func (s *scanner) addNamespaces() {
	for _, n := range s.l.namespaces {
		name := n.Metadata.Name
		props := s.props("Namespace")
		props[model.PropKubeNamespace] = name
		props[model.PropKubeSystem] = name == "kube-system" || name == "kube-public" || name == "kube-node-lease"
		props[model.PropTags] = tags(n.Metadata.Labels)
		level := n.Metadata.Labels[enforceLabel]
		if level != levelBaseline && level != levelRestricted && level != levelPrivileged {
			level = enforceNone
		}
		props[model.PropKubeEnforcedLevel] = level
		if s.l.read["networkpolicies"] {
			props[model.PropKubeNamespacePolicy] = slices.ContainsFunc(s.l.policies, func(p networkPolicy) bool {
				return p.Metadata.Namespace == name && limitsIngress(p) && !allowsAll(p) &&
					len(p.Spec.Selector.Labels) == 0 && len(p.Spec.Selector.Expressions) == 0
			})
		}
		id := s.namespaceNode(name)
		s.b.Add(model.Node{ID: id, Type: model.NodeNamespace, Label: name, Properties: props})
		s.b.Link(s.clusterNode(), model.EdgeContains, id, nil)
	}
}

// instanceID turns a node's provider id into the form clouds use for a machine.
func instanceID(provider string) string {
	scheme, rest, ok := strings.Cut(provider, "://")
	if !ok {
		return ""
	}
	switch scheme {
	case "aws": // aws:///us-east-1a/i-0abc
		id := rest[strings.LastIndexByte(rest, '/')+1:]
		if strings.HasPrefix(id, "i-") {
			return "aws:" + id
		}
	case "azure": // azure:///subscriptions/…
		if p := strings.ToLower("/" + strings.TrimLeft(rest, "/")); strings.HasPrefix(p, "/subscriptions/") {
			return "azure:" + p
		}
	case "gce": // gce://project/zone/name
		if parts := strings.Split(rest, "/"); len(parts) == 3 && !slices.Contains(parts, "") {
			return "gcp:" + rest
		}
	}
	return ""
}

func (s *scanner) machineID(name string) string {
	return model.ResourceID(model.NodeMachine, model.SourceKubernetes, s.cluster+"/node/"+name)
}

func (s *scanner) addMachines() {
	for _, n := range s.l.nodes {
		name := n.Metadata.Name
		props := s.props("Node")
		if id := instanceID(model.Short(n.Spec.ProviderID, 1000)); id != "" {
			props[model.PropInstanceID] = id
		}
		if region := n.Metadata.Labels["topology.kubernetes.io/region"]; region != "" {
			props[model.PropRegion] = model.Short(region, 100)
		}
		if os := n.Status.Info.OS; os != "" {
			props[model.PropOS] = model.Short(os, 200)
		}
		for _, a := range n.Status.Addresses {
			if ip, err := netip.ParseAddr(a.Address); err == nil {
				switch a.Type {
				case "ExternalIP":
					props[model.PropPublicIP] = ip.String()
				case "InternalIP":
					props[model.PropPrivateIP] = ip.String()
				}
			}
		}
		props[model.PropTags] = tags(n.Metadata.Labels)
		props[model.PropRunning] = true
		id := s.machineID(name)
		s.machines[name] = id
		s.b.Add(model.Node{ID: id, Type: model.NodeMachine, Label: name, Properties: props})
		s.b.Link(s.clusterNode(), model.EdgeContains, id, nil)
	}
}

// runsOn returns the node of a machine a pod runs on. Without the list of nodes
// it is only a name.
func (s *scanner) runsOn(name string) string {
	if id, ok := s.machines[name]; ok {
		return id
	}
	id := s.machineID(name)
	s.machines[name] = id
	s.b.Add(model.Node{ID: id, Type: model.NodeMachine, Label: name, Properties: map[string]any{
		model.PropProvider: model.SourceKubernetes, model.PropAccount: s.cluster, model.PropStub: true,
	}})
	s.b.Link(s.clusterNode(), model.EdgeContains, id, nil)
	return id
}

type ref struct{ namespace, kind, name string }

// controllerOf returns the owner that manages an object.
func controllerOf(m *meta) (owner, bool) {
	for _, o := range m.Owners {
		if o.Controller != nil && *o.Controller && valid(o.Name) && valid(o.Kind) {
			return o, true
		}
	}
	return owner{}, false
}

// group puts every pod with the workload that owns it.
func (s *scanner) group() []*workloadObject {
	found := map[ref]*workloadObject{}
	read := s.l.read["pods"]
	add := func(kind string, m meta, template podTemplate, replicas *int) *workloadObject {
		w := &workloadObject{kind: kind, meta: m, template: template, replicas: replicas, podsRead: read}
		found[ref{m.Namespace, kind, m.Name}] = w
		return w
	}
	controllers := func(kind string, list []controller) {
		for _, c := range list {
			add(kind, c.Metadata, c.Spec.Template, c.Spec.Replicas)
		}
	}
	controllers("Deployment", s.l.deployments)
	controllers("StatefulSet", s.l.statefulSets)
	controllers("DaemonSet", s.l.daemonSets)
	for _, c := range s.l.cronJobs {
		add("CronJob", c.Metadata, c.Spec.Job.Spec.Template, nil)
	}

	// A replica set of a deployment and a job of a cron job stand for their owner.
	// Any other is a workload of its own.
	stands := map[ref]ref{}
	for _, part := range []struct {
		kind, owner string
		list        []controller
	}{{"ReplicaSet", "Deployment", s.l.replicaSets}, {"Job", "CronJob", s.l.jobs}} {
		for _, c := range part.list {
			own := ref{c.Metadata.Namespace, part.kind, c.Metadata.Name}
			if o, ok := controllerOf(&c.Metadata); ok && o.Kind == part.owner {
				if _, known := found[ref{own.namespace, o.Kind, o.Name}]; known {
					stands[own] = ref{own.namespace, o.Kind, o.Name}
					continue
				}
			}
			// A replica set kept for rolling back runs nothing.
			if part.kind == "ReplicaSet" && c.Spec.Replicas != nil && *c.Spec.Replicas == 0 {
				continue
			}
			add(part.kind, c.Metadata, c.Spec.Template, c.Spec.Replicas)
		}
	}

	pods := slices.Clone(s.l.pods)
	slices.SortFunc(pods, func(a, b pod) int {
		return cmp.Or(cmp.Compare(a.Metadata.Namespace, b.Metadata.Namespace), cmp.Compare(a.Metadata.Name, b.Metadata.Name))
	})
	for _, p := range pods {
		key := ref{p.Metadata.Namespace, "Pod", p.Metadata.Name}
		// A static pod is owned by its node and stands for itself.
		if o, ok := controllerOf(&p.Metadata); ok && o.Kind != "Node" {
			key = ref{p.Metadata.Namespace, o.Kind, o.Name}
		}
		if to, ok := stands[key]; ok {
			key = to
		}
		w := found[key]
		if w == nil {
			m := meta{Name: key.name, Namespace: key.namespace, Labels: p.Metadata.Labels}
			if key.kind == "Pod" {
				m = p.Metadata
			}
			w = add(key.kind, m, podTemplate{Metadata: p.Metadata, Spec: p.Spec}, nil)
		}
		w.pods = append(w.pods, p)
	}

	out := slices.Collect(maps.Values(found))
	slices.SortFunc(out, func(a, b *workloadObject) int { return cmp.Compare(a.id(s.cluster), b.id(s.cluster)) })
	return out
}

// claims gives, for each volume claim backed by a directory of a node, that
// directory. A pod that mounts the claim mounts the directory.
func (s *scanner) claims() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, v := range s.l.volumes {
		dir := ""
		switch {
		case v.Spec.HostPath != nil:
			dir = v.Spec.HostPath.Path
		case v.Spec.Local != nil:
			dir = v.Spec.Local.Path
		}
		c := v.Spec.Claim
		if dir == "" || c == nil {
			continue
		}
		if out[c.Namespace] == nil {
			out[c.Namespace] = map[string]string{}
		}
		out[c.Namespace][c.Name] = dir
	}
	return out
}

func (s *scanner) addWorkloads() {
	claims := s.claims()
	count := map[string]int{}
	for _, w := range s.group() {
		id, f := describe(s.b, s.cluster, w, claims[w.meta.Namespace], s.l.read["persistentvolumes"])
		namespace := w.meta.Namespace
		count[namespace]++
		if _, known := s.b.Node(s.namespaceNode(namespace)); !known {
			s.b.Add(model.Node{ID: s.namespaceNode(namespace), Type: model.NodeNamespace, Label: namespace, Properties: map[string]any{
				model.PropProvider: model.SourceKubernetes, model.PropAccount: s.cluster, model.PropStub: true,
			}})
			s.b.Link(s.clusterNode(), model.EdgeContains, s.namespaceNode(namespace), nil)
		}
		s.b.Link(s.namespaceNode(namespace), model.EdgeContains, id, nil)
		linkImages(s.b, id, w)

		var machines []string
		for _, p := range w.pods {
			if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" && valid(p.Spec.NodeName) {
				machines = append(machines, p.Spec.NodeName)
			}
		}
		slices.Sort(machines)
		for _, m := range slices.Compact(machines) {
			s.b.Link(id, model.EdgeRunsOn, s.runsOn(m), nil)
		}

		item := &scanned{id: id, object: w, facts: f, account: w.account()}
		s.workloads = append(s.workloads, item)
		s.runsAs(item)
		s.networkPolicy(item)
	}
	for _, n := range s.l.namespaces {
		s.b.Set(s.namespaceNode(n.Metadata.Name), model.PropKubeWorkloads, count[n.Metadata.Name])
	}
}

// runsAs settles whether a workload holds its service account: it does when a
// token for the API server is in a container, or a cloud gives it an identity.
func (s *scanner) runsAs(w *scanned) {
	a := s.account(w.object.meta.Namespace, w.account)
	specs := w.object.specs()
	mounted, sure := tokenMounted(specs, a.automount, s.l.read["serviceaccounts"])
	if sure {
		s.b.Set(w.id, model.PropKubeTokenMounted, mounted)
	}
	w.token = mounted && sure
	if w.token || a.cloud != "" || len(w.facts.audience) > 0 {
		a.used++
		a.holders = append(a.holders, w)
		s.b.Link(w.id, model.EdgeRunsAs, a.id, nil)
	}
}

func limitsIngress(p networkPolicy) bool {
	return len(p.Spec.Types) == 0 || slices.Contains(p.Spec.Types, "Ingress")
}

// allowsAll reports a policy with a rule that lets everything in: one with
// neither a sender nor a port.
func allowsAll(p networkPolicy) bool {
	for _, rule := range p.Spec.Ingress {
		var parts map[string][]any
		if json.Unmarshal(rule, &parts) == nil && len(parts["from"]) == 0 && len(parts["ports"]) == 0 {
			return true
		}
	}
	return false
}

// networkPolicy says whether incoming traffic of a workload is limited. A pod on
// the node's network is not subject to policies.
func (s *scanner) networkPolicy(w *scanned) {
	if !s.l.read["networkpolicies"] {
		return
	}
	labels := w.object.specs()[0].meta.Labels
	selected, open := false, false
	for _, p := range s.l.policies {
		if p.Metadata.Namespace == w.object.meta.Namespace && limitsIngress(p) && selects(p.Spec.Selector, labels) {
			selected, open = true, open || allowsAll(p)
		}
	}
	s.b.Set(w.id, model.PropNetworkPolicy, selected && !open && !w.facts.hostNetwork)
}

// addSecretStores adds, for each namespace, the Secrets in it as one store. It is
// what reading secrets reaches. Only names are ever known of them.
func (s *scanner) addSecretStores() {
	names := map[string][]string{}
	for _, o := range s.l.secrets {
		names[o.Metadata.Namespace] = append(names[o.Metadata.Namespace], o.Metadata.Name)
	}
	for _, n := range s.l.namespaces {
		namespace := n.Metadata.Name
		props := s.props("Secrets")
		props[model.PropKubeNamespace] = namespace
		if s.l.read["secrets"] {
			list := append([]string{}, names[namespace]...)
			slices.Sort(list)
			props[model.PropCount] = len(list)
			props[model.PropKubeSecretNames] = list[:min(len(list), maxSecretNames)]
		}
		id := s.secretStore(namespace)
		s.b.Add(model.Node{ID: id, Type: model.NodeSecretStore, Label: namespace + " secrets", Properties: props})
		s.b.Link(s.namespaceNode(namespace), model.EdgeContains, id, nil)
	}
}

func (s *scanner) secretStore(namespace string) string {
	return model.ResourceID(model.NodeSecretStore, model.SourceKubernetes, s.cluster+"/"+namespace+"/secrets")
}

// issuer returns the token issuer as clouds name it, or "". A name that only
// means something inside the cluster can not be trusted by a cloud.
func issuer(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	host := u.Hostname()
	if isLoopback(host) || strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".local") || host == "kubernetes.default" {
		return ""
	}
	return strings.TrimPrefix(value, "https://")
}

// googleProject returns the project of a GKE cluster, whose workloads Google
// names by the project's pool and not by the issuer.
func (s *scanner) googleProject() string {
	if rest, ok := strings.CutPrefix(issuer(s.l.issuer), "container.googleapis.com/v1/projects/"); ok {
		project, _, _ := strings.Cut(rest, "/")
		return project
	}
	for _, n := range s.l.nodes {
		if rest, ok := strings.CutPrefix(n.Spec.ProviderID, "gce://"); ok && n.Metadata.Labels["cloud.google.com/gke-nodepool"] != "" {
			project, _, _ := strings.Cut(rest, "/")
			return model.Short(project, 100)
		}
	}
	return ""
}
