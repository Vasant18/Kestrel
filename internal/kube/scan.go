package kube

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const atOnce = 6

// listing is every object a scan reads. read says which lists were read whole.
type listing struct {
	namespaces      []namespace
	nodes           []node
	pods            []pod
	services        []service
	serviceAccounts []serviceAccount
	volumes         []persistentVolume
	secrets         []object
	deployments     []controller
	daemonSets      []controller
	statefulSets    []controller
	replicaSets     []controller
	jobs            []controller
	cronJobs        []cronJob
	ingresses       []ingress
	policies        []networkPolicy
	slices          []endpointSlice
	gateways        []gateway
	httpRoutes      []route
	grpcRoutes      []route
	tlsRoutes       []route
	tcpRoutes       []route
	udpRoutes       []route
	grants          []referenceGrant
	roles           []role
	clusterRoles    []role
	roleBindings    []binding
	clusterBindings []binding
	webhooks        []webhookConfiguration
	admitPolicies   []admissionPolicy
	admitBindings   []admissionBinding

	version string
	issuer  string
	read    map[string]bool
	failed  map[string]error
}

type result struct {
	name string
	err  error
}

// into returns the job that reads one list into a field. When the server has no
// such path, the older versions of the list are asked in turn.
func into[T any](c *Collector, name string, to *[]T) func(context.Context) result {
	return func(ctx context.Context) result {
		for ask := name; ; {
			items, err := listAll[T](ctx, c, ask)
			o, _ := findOperation(ask)
			if o.older != "" && fetch.KindOf(err) == fetch.Missing {
				ask = o.older
				continue
			}
			*to = items
			return result{name, err}
		}
	}
}

// optionalGroups are APIs a cluster may not have. Their absence is an answer:
// there is nothing of that kind.
var optionalLists = []string{"gateways", "httproutes", "grpcroutes", "tlsroutes", "tcproutes", "udproutes", "referencegrants", "admissionpolicies", "admissionbindings"}

func (c *Collector) list(ctx context.Context) *listing {
	l := &listing{read: map[string]bool{}, failed: map[string]error{}}
	jobs := []func(context.Context) result{
		into(c, "namespaces", &l.namespaces), into(c, "nodes", &l.nodes), into(c, "pods", &l.pods),
		into(c, "services", &l.services), into(c, "serviceaccounts", &l.serviceAccounts),
		into(c, "persistentvolumes", &l.volumes),
		into(c, "deployments", &l.deployments), into(c, "daemonsets", &l.daemonSets),
		into(c, "statefulsets", &l.statefulSets), into(c, "replicasets", &l.replicaSets),
		into(c, "jobs", &l.jobs), into(c, "cronjobs", &l.cronJobs),
		into(c, "ingresses", &l.ingresses), into(c, "networkpolicies", &l.policies),
		into(c, "endpointslices", &l.slices),
		into(c, "gateways", &l.gateways), into(c, "httproutes", &l.httpRoutes), into(c, "grpcroutes", &l.grpcRoutes),
		into(c, "tlsroutes", &l.tlsRoutes), into(c, "tcproutes", &l.tcpRoutes), into(c, "udproutes", &l.udpRoutes),
		into(c, "referencegrants", &l.grants),
		into(c, "roles", &l.roles), into(c, "clusterroles", &l.clusterRoles),
		into(c, "rolebindings", &l.roleBindings), into(c, "clusterrolebindings", &l.clusterBindings),
		into(c, "validatingwebhooks", &l.webhooks), into(c, "admissionpolicies", &l.admitPolicies),
		into(c, "admissionbindings", &l.admitBindings),
		func(ctx context.Context) result {
			body, err := c.get(ctx, "version", nil)
			l.version = jsonString(body, "gitVersion")
			return result{"version", err}
		},
		func(ctx context.Context) result {
			body, err := c.get(ctx, "issuer", nil)
			l.issuer = jsonString(body, "issuer")
			return result{"issuer", err}
		},
	}
	if c.o.SecretNames {
		jobs = append(jobs, into(c, "secrets", &l.secrets))
	}
	results := make(chan result, len(jobs))
	fetch.Each(ctx, atOnce, jobs, func(ctx context.Context, job func(context.Context) result) {
		results <- job(ctx)
	})
	close(results)
	for r := range results {
		switch {
		case r.err == nil:
			l.read[r.name] = true
		case fetch.KindOf(r.err) == fetch.Missing && slices.Contains(optionalLists, r.name):
			l.read[r.name] = true
		default:
			l.failed[r.name] = r.err
		}
	}
	return l
}

// scanner builds the scan of one cluster from what was listed.
type scanner struct {
	c       *Collector
	l       *listing
	b       *model.Builder
	gaps    *fetch.Gaps
	cluster string

	accounts  map[string]*account // by namespace/name
	workloads []*scanned          // sorted by id
	machines  map[string]string   // node name to node id
	reaches   int                 // edges of access control so far
}

// scanned is a workload that is in the graph.
type scanned struct {
	id       string
	object   *workloadObject
	facts    *facts
	account  string // name of its service account
	token    bool   // a token for the API server is in a container
	exposure exposure
}

// Scan reads the cluster. What could not be read is a warning.
func (c *Collector) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	l := c.list(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(l.read) == 0 {
		return nil, errors.New("kubernetes: nothing could be read")
	}
	s := &scanner{
		c: c, l: l, b: model.NewBuilder(), gaps: &fetch.Gaps{Prefix: "kubernetes"}, cluster: c.cluster,
		accounts: map[string]*account{}, machines: map[string]string{},
	}
	s.clean()
	s.addCluster()
	s.addNamespaces()
	s.addMachines()
	s.readAccounts()
	s.addWorkloads()
	s.expose()
	s.addSecretStores()
	s.access()
	s.report()
	return s.b.Scan(c.Source(), at, s.gaps.Warnings()), nil
}

// report records the lists that failed.
func (s *scanner) report() {
	for name, err := range s.l.failed {
		// Without cloud identities nothing depends on the issuer.
		if name == "issuer" && (fetch.KindOf(err) == fetch.Missing || !s.anyCloudIdentity()) {
			continue
		}
		o, _ := findOperation(name)
		s.gaps.Add(o.permission(), "", "", err)
	}
}

// valid reports a name that can be a part of an id.
func valid(name string) bool {
	return name != "" && len(name) <= 253 && !strings.ContainsFunc(name, func(r rune) bool {
		return r == '/' || unicode.IsControl(r) || unicode.IsSpace(r)
	})
}

// clean drops objects whose names can not be a part of an id. A real API server
// makes none; a hostile one could use them to pass for another resource.
func (s *scanner) clean() {
	l := s.l
	dropped := 0
	ok := func(m *meta, namespaced bool) bool {
		if valid(m.Name) && (!namespaced || valid(m.Namespace)) {
			return true
		}
		dropped++
		return false
	}
	l.namespaces = slices.DeleteFunc(l.namespaces, func(o namespace) bool { return !ok(&o.Metadata, false) })
	l.nodes = slices.DeleteFunc(l.nodes, func(o node) bool { return !ok(&o.Metadata, false) })
	l.pods = slices.DeleteFunc(l.pods, func(o pod) bool { return !ok(&o.Metadata, true) })
	l.services = slices.DeleteFunc(l.services, func(o service) bool { return !ok(&o.Metadata, true) })
	l.serviceAccounts = slices.DeleteFunc(l.serviceAccounts, func(o serviceAccount) bool { return !ok(&o.Metadata, true) })
	l.secrets = slices.DeleteFunc(l.secrets, func(o object) bool { return !ok(&o.Metadata, true) })
	for _, list := range []*[]controller{&l.deployments, &l.daemonSets, &l.statefulSets, &l.replicaSets, &l.jobs} {
		*list = slices.DeleteFunc(*list, func(o controller) bool { return !ok(&o.Metadata, true) })
	}
	l.cronJobs = slices.DeleteFunc(l.cronJobs, func(o cronJob) bool { return !ok(&o.Metadata, true) })
	l.ingresses = slices.DeleteFunc(l.ingresses, func(o ingress) bool { return !ok(&o.Metadata, true) })
	l.gateways = slices.DeleteFunc(l.gateways, func(o gateway) bool { return !ok(&o.Metadata, true) })
	if dropped > 0 {
		s.gaps.Say("%d objects with names that no cluster gives were left out", dropped)
	}
}
