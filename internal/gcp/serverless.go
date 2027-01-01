package gcp

// Cloud Run and Cloud Run functions.

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const (
	runHost        = "run.googleapis.com"
	functionsHost  = "cloudfunctions.googleapis.com"
	nativeRun      = "run.googleapis.com/Service"
	nativeFunction = "cloudfunctions.googleapis.com/Function"
)

type envVariable struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type runService struct {
	Name           string            `json:"name"`
	URI            string            `json:"uri"`
	Ingress        string            `json:"ingress"`
	NoInvokerCheck bool              `json:"invokerIamDisabled"`
	IAP            bool              `json:"iapEnabled"`
	NoDefaultURI   bool              `json:"defaultUriDisabled"`
	Labels         map[string]string `json:"labels"`
	Created        string            `json:"createTime"`
	Template       struct {
		ServiceAccount string `json:"serviceAccount"`
		EncryptionKey  string `json:"encryptionKey"`
		Containers     []struct {
			Image string        `json:"image"`
			Env   []envVariable `json:"env"`
		} `json:"containers"`
	} `json:"template"`

	policy *policy
}

type cloudFunction struct {
	Name        string            `json:"name"`
	Environment string            `json:"environment"`
	State       string            `json:"state"`
	Labels      map[string]string `json:"labels"`
	Updated     string            `json:"updateTime"`
	KMSKey      string            `json:"kmsKeyName"`
	Build       struct {
		Runtime string            `json:"runtime"`
		Env     map[string]string `json:"environmentVariables"`
	} `json:"buildConfig"`
	Service struct {
		Account string            `json:"serviceAccountEmail"`
		Ingress string            `json:"ingressSettings"`
		TLS     string            `json:"securityLevel"`
		Run     string            `json:"service"`
		Env     map[string]string `json:"environmentVariables"`
	} `json:"serviceConfig"`

	policy *policy
}

type runInventory struct {
	services  []runService
	functions []cloudFunction
	byName    map[string]*runService
	nodes     map[string]string // service or function name to node id
}

// A region, as it goes into the host name of a regional API.
var regionName = regexp.MustCompile(`^[a-z]{2,20}-[a-z]{2,20}\d{1,2}$`)

func (s *scan) readServerless(ctx context.Context) {
	r := &s.inv.run
	var wg sync.WaitGroup
	wg.Go(func() {
		project := escaped(s.id)
		locations, err := s.locations(ctx, "run.locations.list", runHost, "/v1/projects/"+project+"/locations")
		s.miss("run.locations.list", "projects", s.id, err)
		found := make([][]runService, len(locations))
		var order []int
		for i := range locations {
			order = append(order, i)
		}
		detail(ctx, s, "regions", order, func(ctx context.Context, i int) {
			services, err := list[runService](ctx, s.c, "run.services.list", runHost,
				"/v2/projects/"+project+"/locations/"+locations[i]+"/services", nil, "services")
			s.miss("run.services.list", "regions", locations[i], err)
			found[i] = services
		})
		r.services = slices.Concat(found...)
		detail(ctx, s, "Cloud Run services", ptrs(r.services), func(ctx context.Context, v *runService) {
			p, err := s.policyOf(ctx, "run.services.getIamPolicy", runHost, "/v2/"+escaped(v.Name)+":getIamPolicy")
			s.miss("run.services.getIamPolicy", "services", last(v.Name), err)
			v.policy = p
		})
	})
	wg.Go(func() {
		found, err := list[cloudFunction](ctx, s.c, "functions.list", functionsHost,
			"/v2/projects/"+escaped(s.id)+"/locations/-/functions", nil, "functions")
		s.miss("cloudfunctions.functions.list", "projects", s.id, err)
		r.functions = found
	})
	wg.Wait()
	r.byName = map[string]*runService{}
	for i := range r.services {
		r.byName[r.services[i].Name] = &r.services[i]
	}
	// A function of the first generation has its own policy; a newer one is
	// called through its Cloud Run service.
	detail(ctx, s, "functions", ptrs(r.functions), func(ctx context.Context, f *cloudFunction) {
		if r.byName[f.Service.Run] != nil {
			return
		}
		if f.Service.Run != "" {
			p, err := s.policyOf(ctx, "run.services.getIamPolicy", runHost, "/v2/"+escaped(f.Service.Run)+":getIamPolicy")
			s.miss("run.services.getIamPolicy", "services", last(f.Service.Run), err)
			f.policy = p
			return
		}
		p, err := s.policyOf(ctx, "functions.getIamPolicy", functionsHost, "/v2/"+escaped(f.Name)+":getIamPolicy")
		s.miss("cloudfunctions.functions.getIamPolicy", "functions", last(f.Name), err)
		f.policy = p
	})
}

// calledByAnyone reports whether a policy lets anyone call the service, and the
// condition on that. A role that only shows the service does not count.
func calledByAnyone(p *policy) (public bool, cond string) {
	for _, b := range p.Bindings {
		if b.Role == "roles/run.viewer" || b.Role == "roles/cloudfunctions.viewer" || b.Role == roleViewer {
			continue
		}
		if !slices.Contains(b.Members, "allUsers") && !slices.Contains(b.Members, "allAuthenticatedUsers") {
			continue
		}
		if b.Condition == nil {
			return true, ""
		}
		public, cond = true, cmp.Or(model.Short(b.Condition.Title, 100), "a condition")
	}
	return public, cond
}

// reachable judges who can call a service or function and sets what follows.
// internet says that requests from the internet are taken at all.
func (s *scan) reachable(id string, internet, noCheck, iap bool, p *policy) {
	public, cond := noCheck, ""
	known := noCheck
	if p != nil && !noCheck {
		public, cond = calledByAnyone(p)
		known = true
	}
	if iap {
		public, known = false, true
	}
	s.b.Set(id, model.PropPublicEndpoint, internet)
	if known {
		s.b.Set(id, model.PropPublic, public)
		s.b.Set(id, model.PropAnonymousAccess, public)
	}
	switch {
	case !internet:
		s.notExposed(id, "it takes requests from inside the network or through a load balancer only")
		s.b.Set(id, model.PropOpenPorts, []string{})
	case !known:
	case public:
		s.b.Set(id, model.PropOpenPorts, []string{"tcp/443"})
		s.expose(id, []string{"tcp/443"}, "it takes requests from the internet and anyone may call it", cond)
	default:
		s.notExposed(id, "a request has to be signed by an identity that may call it")
		s.b.Set(id, model.PropOpenPorts, []string{})
	}
}

// runtimeAccount links a service or function to the account it runs as. Without
// one of its own it is the default compute account of the project.
func (s *scan) runtimeAccount(id, email string) {
	if email == "" || email == "default" {
		n := s.project.number()
		if n == "" {
			return
		}
		email = n + "-compute@developer.gserviceaccount.com"
	}
	email = strings.ToLower(email)
	if !emailAddress.MatchString(email) {
		return
	}
	s.b.Set(id, model.PropGCPServiceAccount, email)
	s.b.Set(id, model.PropGCPDefaultSA, defaultComputeAccount.MatchString(email))
	s.b.Link(id, model.EdgeRunsAs, s.serviceAccountStub(email), nil)
}

func (s *scan) usesImage(node, reference string) {
	reference = model.Short(reference, 512)
	id := model.ImageNodeID("ref:" + reference)
	if _, digest, ok := strings.Cut(reference, "@sha256:"); ok && len(digest) == 64 && strings.Trim(digest, "0123456789abcdef") == "" {
		id = model.ImageNodeID("sha256:" + digest)
	}
	s.b.Add(model.Node{ID: id, Type: model.NodeImage, Label: reference, Properties: map[string]any{model.PropImage: reference}})
	s.b.Link(node, model.EdgeUsesImage, id, nil)
}

func (s *scan) addServerless() {
	r := &s.inv.run
	r.nodes = map[string]string{}
	// The services that are a function are reported as the function.
	isFunction := map[string]bool{}
	for _, f := range r.functions {
		if f.Service.Run != "" {
			isFunction[f.Service.Run] = true
		}
	}
	for i := range r.services {
		if v := &r.services[i]; !isFunction[v.Name] {
			s.addRunService(v)
		}
	}
	for i := range r.functions {
		s.addFunction(&r.functions[i])
	}
}

func (s *scan) addRunService(v *runService) {
	var images, env []string
	for _, c := range v.Template.Containers {
		if c.Image != "" {
			images = append(images, model.Short(c.Image, 512))
		}
		for _, e := range c.Env {
			env = append(env, e.Name+"="+e.Value)
		}
	}
	props := map[string]any{
		model.PropTags: tags(v.Labels), model.PropGCPIngress: model.Short(v.Ingress, 60), model.PropGCPIAP: v.IAP,
		model.PropCustomerKey: v.Template.EncryptionKey != "",
		// A service runs in a sandbox that gives it nothing of the machine.
		model.PropPrivileged: false, model.PropHostNetwork: false, model.PropHostPID: false,
	}
	if len(images) > 0 {
		props[model.PropImage], props[model.PropImages] = images[0], images
	}
	created(props, v.Created)
	location := after(v.Name, "locations")
	id := s.add(model.NodeWorkload, "//run.googleapis.com/"+v.Name, last(v.Name), nativeRun, location, props)
	s.inv.run.nodes[location+"/"+last(v.Name)] = id
	s.reachable(id, v.Ingress == "INGRESS_TRAFFIC_ALL" && !v.NoDefaultURI, v.NoInvokerCheck, v.IAP, v.policy)
	s.runtimeAccount(id, v.Template.ServiceAccount)
	workload.AddSecrets(s.b, id, id, env)
	for _, image := range images {
		s.usesImage(id, image)
	}
}

func (s *scan) addFunction(f *cloudFunction) {
	location := after(f.Name, "locations")
	props := map[string]any{
		model.PropTags: tags(f.Labels), model.PropGCPIngress: model.Short(f.Service.Ingress, 60),
		model.PropCustomerKey: f.KMSKey != "",
	}
	if f.Build.Runtime != "" {
		props[model.PropEngine] = model.Short(f.Build.Runtime, 60)
	}
	if f.Service.TLS != "" {
		props[model.PropTLSRequired] = f.Service.TLS == "SECURE_ALWAYS"
	} else if f.Environment == "GEN_2" {
		// The run.app address sends plain HTTP on to TLS.
		props[model.PropTLSRequired] = true
	}
	id := s.add(model.NodeFunction, "//cloudfunctions.googleapis.com/"+f.Name, last(f.Name), nativeFunction, location, props)
	s.inv.run.nodes[location+"/"+last(f.Name)] = id
	policy, noCheck, iap := f.policy, false, false
	var env []string
	if v := s.inv.run.byName[f.Service.Run]; v != nil {
		policy, noCheck, iap = v.policy, v.NoInvokerCheck, v.IAP
		s.inv.run.nodes[location+"/"+last(v.Name)] = id
	}
	s.reachable(id, f.Service.Ingress == "ALLOW_ALL", noCheck, iap, policy)
	s.runtimeAccount(id, f.Service.Account)
	for _, variables := range []map[string]string{f.Service.Env, f.Build.Env} {
		for k, v := range variables {
			env = append(env, k+"="+v)
		}
	}
	slices.Sort(env)
	workload.AddSecrets(s.b, id, id, env)
}

// serverless finds the service or function behind a network endpoint group.
func (s *scan) serverless(g *endpointGroup) string {
	region := last(g.Region)
	switch {
	case g.CloudRun != nil && g.CloudRun.Service != "":
		return s.inv.run.nodes[region+"/"+g.CloudRun.Service]
	case g.CloudFunction != nil && g.CloudFunction.Function != "":
		return s.inv.run.nodes[region+"/"+g.CloudFunction.Function]
	}
	return ""
}
