package kube

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const maxReasons = 4

// exposure is what leads to a workload from outside its cluster.
type exposure struct {
	found    bool
	direct   map[string]bool // ports of the nodes, "tcp/30080"
	internet bool            // one of them is on a public address
	reasons  []string
}

func (e *exposure) add(reason string) {
	e.found = true
	if len(e.reasons) < maxReasons && !slices.Contains(e.reasons, reason) {
		e.reasons = append(e.reasons, reason)
	}
}

func (e *exposure) publish(port, reason string) {
	if e.direct == nil {
		e.direct = map[string]bool{}
	}
	e.direct[port] = true
	e.add(reason)
}

// public reports whether an address a load balancer was given is one on the
// internet. A name counts as one unless it says otherwise.
func public(address string) bool {
	if ip, err := netip.ParseAddr(address); err == nil {
		ip = ip.Unmap()
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	}
	name := strings.ToLower(strings.TrimSuffix(address, "."))
	return name != "" && name != "localhost" && !strings.HasPrefix(name, "internal-") &&
		!strings.HasSuffix(name, ".internal") && !strings.HasSuffix(name, ".local")
}

// internalService reports a load balancer that its annotations keep inside the
// cloud's network.
func internalService(a annotations) bool {
	return strings.EqualFold(a["service.beta.kubernetes.io/aws-load-balancer-internal"], "true") ||
		a["service.beta.kubernetes.io/aws-load-balancer-internal"] == "0.0.0.0/0" ||
		strings.EqualFold(a["service.beta.kubernetes.io/aws-load-balancer-scheme"], "internal") ||
		strings.EqualFold(a["service.beta.kubernetes.io/azure-load-balancer-internal"], "true") ||
		strings.EqualFold(a["networking.gke.io/load-balancer-type"], "internal") ||
		strings.EqualFold(a["cloud.google.com/load-balancer-type"], "internal")
}

// restricted reports source ranges that keep some of the internet out.
func restricted(ranges []string) bool {
	return len(ranges) > 0 && !slices.ContainsFunc(ranges, func(r string) bool {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		return err != nil || p.Bits() == 0
	})
}

func addresses(status loadBalancerStatus) []string {
	var out []string
	for _, i := range status.Ingress {
		for _, a := range []string{i.IP, i.Hostname} {
			if a != "" {
				out = append(out, model.Short(a, 253))
			}
		}
	}
	return out
}

// balancer is a service of type LoadBalancer, an ingress or a gateway.
type balancer struct {
	id      string
	exposed bool
	reason  string
}

func (s *scanner) balancerID(namespace, kind, name string) string {
	return model.ResourceID(model.NodeLoadBalancer, model.SourceKubernetes, s.cluster+"/"+namespace+"/"+kind+"/"+name)
}

// addBalancer adds the node of a load balancer. With ports it is reachable from
// outside, from the internet when one of its addresses is public.
func (s *scanner) addBalancer(native string, m meta, ports, addrs []string, props map[string]any) balancer {
	kind := strings.ToLower(native)
	out := balancer{id: s.balancerID(m.Namespace, kind, m.Name), exposed: len(ports) > 0}
	all := s.props(native)
	all[model.PropKubeNamespace] = m.Namespace
	for k, v := range props {
		all[k] = v
	}
	all[model.PropExposed] = out.exposed
	scope := model.ScopeNetwork
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && public(a) {
			all[model.PropPublicIP] = ip.String()
		}
		if public(a) {
			scope = model.ScopeInternet
		}
	}
	if out.exposed {
		slices.Sort(ports)
		ports = slices.Compact(ports)
		out.reason = "through " + kind + " " + m.Namespace + "/" + m.Name
		all[model.PropOpenPorts] = ports
		all[model.PropExposureReason] = "reachable at " + strings.Join(addrs, ", ")
		if len(addrs) == 0 {
			all[model.PropExposureReason] = "no address is shown in its status"
		}
		s.b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	}
	s.b.Add(model.Node{ID: out.id, Type: model.NodeLoadBalancer, Label: m.Namespace + "/" + m.Name, Properties: all})
	s.b.Link(s.namespaceNode(m.Namespace), model.EdgeContains, out.id, nil)
	if out.exposed {
		s.b.Link(model.InternetID, model.EdgeExposes, out.id, map[string]any{model.PropPorts: ports, model.PropScope: scope})
	}
	return out
}

// route sends a balancer on to a workload.
func (s *scanner) route(from balancer, to *scanned, linked map[[2]string]bool) {
	if k := [2]string{from.id, to.id}; !linked[k] {
		linked[k] = true
		s.b.Link(from.id, model.EdgeRoutesTo, to.id, nil)
	}
	if from.exposed {
		to.exposure.add(from.reason)
	}
}

// backends returns, for each service by namespace/name, the workloads it sends
// traffic to.
func (s *scanner) backends() map[string][]*scanned {
	type labelled struct {
		w      *scanned
		labels []map[string]string // of its pods and of its template, each once
	}
	owner := map[string]*scanned{} // by namespace/pod
	byNamespace := map[string][]labelled{}
	for _, w := range s.workloads {
		namespace := w.object.meta.Namespace
		item, seen := labelled{w: w}, map[string]bool{}
		for _, p := range append(w.object.specs(), spec{&w.object.template.Spec, &w.object.template.Metadata}) {
			if key := fmt.Sprint(p.meta.Labels); !seen[key] {
				seen[key] = true
				item.labels = append(item.labels, p.meta.Labels)
			}
		}
		byNamespace[namespace] = append(byNamespace[namespace], item)
		for _, p := range w.object.pods {
			owner[namespace+"/"+p.Metadata.Name] = w
		}
	}
	out := map[string][]*scanned{}
	for _, svc := range s.l.services {
		key := svc.Metadata.Namespace + "/" + svc.Metadata.Name
		if len(svc.Spec.Selector) > 0 {
			selector := labelSelector{Labels: svc.Spec.Selector}
			for _, item := range byNamespace[svc.Metadata.Namespace] {
				if slices.ContainsFunc(item.labels, func(l map[string]string) bool { return selects(selector, l) }) {
					out[key] = append(out[key], item.w)
				}
			}
			continue
		}
		// Without a selector the endpoints are written by someone, and say which
		// pods they are.
		for _, slice := range s.l.slices {
			if slice.Metadata.Namespace != svc.Metadata.Namespace || slice.Metadata.Labels["kubernetes.io/service-name"] != svc.Metadata.Name {
				continue
			}
			for _, e := range slice.Endpoints {
				if e.Target == nil || e.Target.Kind != "Pod" {
					continue
				}
				if w := owner[svc.Metadata.Namespace+"/"+e.Target.Name]; w != nil && !slices.Contains(out[key], w) {
					out[key] = append(out[key], w)
				}
			}
		}
	}
	return out
}

func portName(protocolName string, number int) string {
	return protocol(protocolName) + "/" + strconv.Itoa(number)
}

func (s *scanner) exposeServices(backends map[string][]*scanned, linked map[[2]string]bool) {
	for _, svc := range s.l.services {
		m := svc.Metadata
		key := m.Namespace + "/" + m.Name
		targets := backends[key]
		var nodePorts, ports []string
		for _, p := range svc.Spec.Ports {
			ports = append(ports, portName(p.Protocol, p.Port))
			if p.NodePort > 0 {
				nodePorts = append(nodePorts, portName(p.Protocol, p.NodePort))
			}
		}
		publish := func(list []string, how string) {
			for _, w := range targets {
				for _, p := range list {
					w.exposure.publish(p, how+" of service "+key)
				}
			}
		}
		for _, a := range svc.Spec.ExternalIPs {
			publish(ports, "external address")
			for _, w := range targets {
				w.exposure.internet = w.exposure.internet || public(a)
			}
		}
		switch svc.Spec.Type {
		case "NodePort":
			publish(nodePorts, "node port")
		case "LoadBalancer":
			if internalService(m.Annotations) {
				continue
			}
			addrs := addresses(svc.Status.LoadBalancer)
			props := map[string]any{model.PropKubeSourceRanges: restricted(svc.Spec.SourceRanges)}
			switch {
			case restricted(svc.Spec.SourceRanges):
				s.addBalancer("Service", m, nil, addrs, props)
			case len(addrs) == 0:
				// No balancer yet, but the ports of the nodes are already open.
				publish(nodePorts, "node port")
			default:
				lb := s.addBalancer("Service", m, ports, addrs, props)
				for _, w := range targets {
					s.route(lb, w, linked)
				}
			}
		}
	}
}

func (s *scanner) exposeIngresses(backends map[string][]*scanned, linked map[[2]string]bool) {
	for _, in := range s.l.ingresses {
		m := in.Metadata
		class := m.Annotations["kubernetes.io/ingress.class"]
		if in.Spec.Class != nil {
			class = *in.Spec.Class
		}
		scheme := m.Annotations["alb.ingress.kubernetes.io/scheme"]
		// An AWS load balancer of an ingress is internal unless it says otherwise.
		internal := class == "gce-internal" || scheme == "internal" || class == "alb" && scheme != "internet-facing"
		ports := []string{"tcp/80"}
		if len(in.Spec.TLS) > 0 {
			ports = append(ports, "tcp/443")
		}
		if internal {
			ports = nil
		}
		lb := s.addBalancer("Ingress", m, ports, addresses(in.Status.LoadBalancer), map[string]any{model.PropKubeTLS: len(in.Spec.TLS) > 0})
		services := []*backend{in.Spec.Default}
		for _, r := range in.Spec.Rules {
			if r.HTTP != nil {
				for i := range r.HTTP.Paths {
					services = append(services, &r.HTTP.Paths[i].Backend)
				}
			}
		}
		for _, b := range services {
			if b == nil || b.Service == nil {
				continue
			}
			for _, w := range backends[m.Namespace+"/"+b.Service.Name] {
				s.route(lb, w, linked)
			}
		}
	}
}

func value(p *string, otherwise string) string {
	if p == nil {
		return otherwise
	}
	return *p
}

// granted reports whether a reference grant lets a route of one namespace send
// traffic to a service of another.
func (s *scanner) granted(kind, from, to, service string) bool {
	return slices.ContainsFunc(s.l.grants, func(g referenceGrant) bool {
		if g.Metadata.Namespace != to {
			return false
		}
		source, target := false, false
		for _, f := range g.Spec.From {
			source = source || f.Group == gatewayGroup && f.Kind == kind && f.Namespace == from
		}
		for _, t := range g.Spec.To {
			target = target || t.Group == "" && t.Kind == "Service" && (t.Name == nil || *t.Name == service)
		}
		return source && target
	})
}

func (s *scanner) exposeGateways(backends map[string][]*scanned, linked map[[2]string]bool) {
	type attached struct {
		balancer
		from string // which namespaces routes may come from
	}
	found := map[string]attached{}
	for _, g := range s.l.gateways {
		m := g.Metadata
		var ports []string
		tls, from := len(g.Spec.Listeners) > 0, "Same"
		for _, l := range g.Spec.Listeners {
			p := "tcp"
			if l.Protocol == "UDP" {
				p = "udp"
			}
			if l.Port > 0 && l.Port < 65536 {
				ports = append(ports, portName(p, l.Port))
			}
			tls = tls && (l.Protocol == "HTTPS" || l.Protocol == "TLS")
			if a := l.Allowed; a != nil && a.Namespaces != nil && a.Namespaces.From != "Same" && a.Namespaces.From != "" {
				from = a.Namespaces.From
			}
		}
		var addrs []string
		for _, a := range g.Status.Addresses {
			addrs = append(addrs, model.Short(a.Value, 253))
		}
		lb := s.addBalancer("Gateway", m, ports, addrs, map[string]any{model.PropKubeTLS: tls})
		found[m.Namespace+"/"+m.Name] = attached{lb, from}
	}
	for _, kind := range []struct {
		name   string
		routes []route
	}{{"HTTPRoute", s.l.httpRoutes}, {"GRPCRoute", s.l.grpcRoutes}, {"TLSRoute", s.l.tlsRoutes}, {"TCPRoute", s.l.tcpRoutes}, {"UDPRoute", s.l.udpRoutes}} {
		for _, r := range kind.routes {
			namespace := r.Metadata.Namespace
			for _, parent := range r.Spec.Parents {
				if value(parent.Group, gatewayGroup) != gatewayGroup || value(parent.Kind, "Gateway") != "Gateway" {
					continue
				}
				to := value(parent.Namespace, namespace)
				gw, ok := found[to+"/"+parent.Name]
				if !ok || to != namespace && gw.from == "Same" {
					continue
				}
				for _, rule := range r.Spec.Rules {
					for _, b := range rule.Backends {
						if value(b.Group, "") != "" || value(b.Kind, "Service") != "Service" {
							continue
						}
						target := value(b.Namespace, namespace)
						if target != namespace && !s.granted(kind.name, namespace, target, b.Name) {
							continue
						}
						for _, w := range backends[target+"/"+b.Name] {
							s.route(gw.balancer, w, linked)
						}
					}
				}
			}
		}
	}
}

// exposureLists are what has to be read to say that nothing leads to a workload.
var exposureLists = []string{"pods", "services", "ingresses", "gateways", "httproutes", "grpcroutes", "tlsroutes", "tcproutes", "udproutes", "referencegrants", "endpointslices"}

// expose works out what reaches each workload from outside the cluster.
func (s *scanner) expose() {
	backends := s.backends()
	linked := map[[2]string]bool{}
	s.exposeServices(backends, linked)
	s.exposeIngresses(backends, linked)
	s.exposeGateways(backends, linked)

	complete := !slices.ContainsFunc(exposureLists, func(name string) bool { return !s.l.read[name] })
	for _, w := range s.workloads {
		for _, p := range sorted(w.facts.hostPorts) {
			w.exposure.publish(p, "host port")
		}
		if w.facts.hostNetwork {
			for _, p := range sorted(w.facts.containerPorts) {
				w.exposure.publish(p, "port on the node's network")
			}
		}
		e := &w.exposure
		switch {
		case e.found:
			s.b.Set(w.id, model.PropExposed, true)
			s.b.Set(w.id, model.PropExposureReason, strings.Join(e.reasons, "; "))
		case w.facts.hostNetwork:
			// What it listens on is not declared, so it can not be said.
		case complete:
			s.b.Set(w.id, model.PropExposed, false)
		}
		if len(e.direct) == 0 {
			continue
		}
		ports := sorted(e.direct)
		s.b.Set(w.id, model.PropPublishedPorts, ports)
		scope := model.ScopeNetwork
		if e.internet {
			scope = model.ScopeInternet
		}
		s.b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
		s.b.Link(model.InternetID, model.EdgeExposes, w.id, map[string]any{model.PropPorts: ports, model.PropScope: scope})
	}
}
