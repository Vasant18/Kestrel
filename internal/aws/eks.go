package aws

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

type eksCluster struct {
	ARN       string      `json:"arn"`
	Name      string      `json:"name"`
	Endpoint  string      `json:"endpoint"`
	Version   string      `json:"version"`
	Status    string      `json:"status"`
	CreatedAt json.Number `json:"createdAt"`
	Network   *struct {
		Public  *bool    `json:"endpointPublicAccess"`
		Private *bool    `json:"endpointPrivateAccess"`
		CIDRs   []string `json:"publicAccessCidrs"`
	} `json:"resourcesVpcConfig"`
	Logging *struct {
		Types []struct {
			Types   []string `json:"types"`
			Enabled bool     `json:"enabled"`
		} `json:"clusterLogging"`
	} `json:"logging"`
	Identity struct {
		OIDC struct {
			Issuer string `json:"issuer"`
		} `json:"oidc"`
	} `json:"identity"`
	Encryption []struct {
		Resources []string `json:"resources"`
	} `json:"encryptionConfig"`
}

type podIdentity struct {
	Role      string `json:"roleArn"`
	Namespace string `json:"namespace"`
	Account   string `json:"serviceAccount"`
}

type clusterFacts struct {
	name      string
	cluster   *eksCluster
	nodeRoles []string
	rolesRead bool
	pods      []podIdentity
}

// eksNames reads every page of an EKS list of names.
func (s *scan) eksNames(ctx context.Context, region, op string, args []string, take func(*eksList) []string) ([]string, error) {
	var out []string
	err := restPages(ctx, s, region, op, args, "nextToken", "maxResults", "100", func(p *eksList) string {
		out = append(out, take(p)...)
		return p.NextToken
	})
	return out, err
}

type eksList struct {
	Clusters     []string `json:"clusters"`
	Nodegroups   []string `json:"nodegroups"`
	Associations []struct {
		ID string `json:"associationId"`
	} `json:"associations"`
	NextToken string `json:"nextToken"`
}

func (s *scan) readCluster(ctx context.Context, region, name string) clusterFacts {
	f := clusterFacts{name: name}
	var out struct {
		Cluster *eksCluster `json:"cluster"`
	}
	if err := s.client.json(ctx, request{op: "eks:DescribeCluster", region: region, args: []string{name}}, &out); err != nil {
		s.fail("eks:DescribeCluster", "clusters", name, err)
		return f
	}
	f.cluster = out.Cluster

	groups, err := s.eksNames(ctx, region, "eks:ListNodegroups", []string{name}, func(p *eksList) []string { return p.Nodegroups })
	s.fail("eks:ListNodegroups", "clusters", name, err)
	f.rolesRead = err == nil
	for _, g := range groups {
		var group struct {
			Nodegroup struct {
				Role string `json:"nodeRole"`
			} `json:"nodegroup"`
		}
		if err := s.client.json(ctx, request{op: "eks:DescribeNodegroup", region: region, args: []string{name, g}}, &group); err != nil {
			s.fail("eks:DescribeNodegroup", "node groups", g, err)
			f.rolesRead = false
			continue
		}
		f.nodeRoles = append(f.nodeRoles, model.Short(group.Nodegroup.Role, maxID))
	}

	ids, err := s.eksNames(ctx, region, "eks:ListPodIdentityAssociations", []string{name}, func(p *eksList) []string {
		var ids []string
		for _, a := range p.Associations {
			ids = append(ids, a.ID)
		}
		return ids
	})
	s.fail("eks:ListPodIdentityAssociations", "clusters", name, err)
	for _, id := range ids {
		var a struct {
			Association podIdentity `json:"association"`
		}
		if err := s.client.json(ctx, request{op: "eks:DescribePodIdentityAssociation", region: region, args: []string{name, id}}, &a); err != nil {
			s.fail("eks:DescribePodIdentityAssociation", "pod identity associations", id, err)
			continue
		}
		f.pods = append(f.pods, a.Association)
	}
	return f
}

func (s *scan) readEKS(ctx context.Context, region string) apply {
	names, err := s.eksNames(ctx, region, "eks:ListClusters", nil, func(p *eksList) []string { return p.Clusters })
	s.fail("eks:ListClusters", "regions", region, err)
	found := gather(ctx, names, func(ctx context.Context, name string) clusterFacts { return s.readCluster(ctx, region, name) })
	return func() {
		for _, f := range found {
			if f.name != "" {
				s.addCluster(region, f)
			}
		}
	}
}

// apiHost is the host of a cluster address in lower case, without the port that
// HTTPS uses anyway.
func apiHost(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Host), ":443")
}

func (s *scan) addCluster(region string, f clusterFacts) {
	arn := s.arn("eks", region, "cluster/"+f.name)
	p := map[string]any{}
	c := f.cluster
	host := ""
	if c != nil {
		if strings.HasPrefix(c.ARN, "arn:") {
			arn = c.ARN
		}
		if host = apiHost(c.Endpoint); host != "" {
			p[model.PropEndpoint] = model.Short(host, maxLabel)
		}
		if c.Version != "" {
			p[model.PropVersion] = model.Short(c.Version, 32)
		}
		setEpoch(p, model.PropCreatedAt, c.CreatedAt)
		if n := c.Network; n != nil && n.Public != nil {
			p[model.PropPublicEndpoint] = *n.Public
			cidrs := []string{}
			for _, cidr := range n.CIDRs[:min(len(n.CIDRs), maxCIDRs)] {
				cidrs = append(cidrs, model.Short(cidr, 64))
			}
			var allowed []block
			for _, cidr := range n.CIDRs {
				allowed = append(allowed, blockOf(cidr, everyPort))
			}
			anyone := !openToEvery(anyV4, allowed).empty() || !openToEvery(anyV6, allowed).empty()
			switch {
			case !*n.Public:
				p[model.PropExposed], p[model.PropOpenPorts], p[model.PropExposureReason] = false, []string{}, "its API endpoint is private"
			case anyone:
				p[model.PropAllowedCIDRs] = cidrs
				p[model.PropExposed], p[model.PropOpenPorts] = true, []string{"tcp/443"}
				p[model.PropExposureReason] = "its API endpoint is public and open to every address"
			default:
				p[model.PropAllowedCIDRs] = cidrs
				p[model.PropExposed], p[model.PropOpenPorts] = false, []string{}
				p[model.PropExposureReason] = "its public API endpoint lets only listed addresses in"
			}
		}
		if c.Logging != nil {
			audit := false
			for _, l := range c.Logging.Types {
				audit = audit || l.Enabled && slices.Contains(l.Types, "audit")
			}
			p[model.PropLogging] = audit
		}
		envelope := false
		for _, e := range c.Encryption {
			envelope = envelope || slices.Contains(e.Resources, "secrets")
		}
		p[model.PropAWSSecretsEncrypted] = envelope
		if issuer, ok := strings.CutPrefix(c.Identity.OIDC.Issuer, "https://"); ok {
			p[model.PropAWSOIDCIssuer] = model.Short(issuer, maxLabel)
		}
	}
	if f.rolesRead {
		slices.Sort(f.nodeRoles)
		p[model.PropAWSNodeRoles] = append([]string{}, slices.Compact(f.nodeRoles)...)
	}
	id := s.node(model.NodeCluster, arn, f.name, region, "AWS::EKS::Cluster", p)
	if exposed, _ := p[model.PropExposed].(bool); exposed {
		s.expose(id, []string{"tcp/443"})
	}
	if host == "" {
		return
	}
	// With Pod Identity the association, not the trust policy, says which
	// service account becomes which role.
	for _, pod := range f.pods {
		if !strings.HasPrefix(pod.Role, "arn:") || pod.Namespace == "" || pod.Account == "" ||
			strings.ContainsAny(pod.Namespace+pod.Account, " *?") {
			continue
		}
		s.federate(pod.Role, "endpoint:"+host+" system:serviceaccount:"+model.Short(pod.Namespace, 253)+":"+model.Short(pod.Account, 253))
	}
}

// federate adds a subject that may become a role.
func (s *scan) federate(role, subject string) {
	id := nodeID(model.NodeIdentity, role)
	if _, ok := s.b.Node(id); !ok {
		s.stub(model.NodeIdentity, role)
	}
	s.addSubjects(id, subject)
}

type repository struct {
	Arn            string      `json:"repositoryArn"`
	Name           string      `json:"repositoryName"`
	Mutability     string      `json:"imageTagMutability"`
	CreatedAt      json.Number `json:"createdAt"`
	ScanningConfig *struct {
		OnPush *bool `json:"scanOnPush"`
	} `json:"imageScanningConfiguration"`
	Encryption *struct {
		Type string `json:"encryptionType"`
		Key  string `json:"kmsKey"`
	} `json:"encryptionConfiguration"`

	policy string
	unread bool
}

type scanRule struct {
	Frequency string `json:"scanFrequency"`
	Filters   []struct {
		Filter string `json:"filter"`
	} `json:"repositoryFilters"`
}

// registryScanning is how the registry of a region scans, nil when that could
// not be read.
type registryScanning struct {
	Type  string     `json:"scanType"`
	Rules []scanRule `json:"rules"`
}

// onPush tells whether an image pushed to a repository is scanned. Rules of the
// registry take the place of the setting of the repository, and enhanced scanning
// knows only the rules.
func (r *registryScanning) onPush(repository string, setting *bool) (scanned, known bool) {
	if r == nil {
		return false, false
	}
	enhanced := r.Type == "ENHANCED"
	if !enhanced && len(r.Rules) == 0 {
		return setting != nil && *setting, setting != nil
	}
	for _, rule := range r.Rules {
		if rule.Frequency != "SCAN_ON_PUSH" && !(enhanced && rule.Frequency == "CONTINUOUS_SCAN") {
			continue
		}
		for _, f := range rule.Filters {
			// A filter without "*" matches every name that holds it.
			if strings.Contains(f.Filter, "*") && glob(f.Filter, repository) || !strings.Contains(f.Filter, "*") && f.Filter != "" && strings.Contains(repository, f.Filter) {
				return true, true
			}
		}
	}
	return false, true
}

func (s *scan) readECR(ctx context.Context, region string) apply {
	var found []repository
	type listPage struct {
		Repositories []repository `json:"repositories"`
		NextToken    string       `json:"nextToken"`
	}
	err := jsonPages(ctx, s, region, "ecr:DescribeRepositories", "nextToken", map[string]any{"maxResults": 1000}, func(p *listPage) string {
		found = append(found, p.Repositories...)
		return p.NextToken
	})
	s.fail("ecr:DescribeRepositories", "regions", region, err)
	var registry *registryScanning
	if len(found) > 0 {
		var out struct {
			Configuration *registryScanning `json:"scanningConfiguration"`
		}
		err := s.client.json(ctx, request{op: "ecr:GetRegistryScanningConfiguration", region: region}, &out)
		s.fail("ecr:GetRegistryScanningConfiguration", "regions", region, err)
		if err == nil {
			registry = out.Configuration
		}
	}
	found = gather(ctx, found, func(ctx context.Context, r repository) repository {
		var out struct {
			Text string `json:"policyText"`
		}
		err := s.client.json(ctx, request{op: "ecr:GetRepositoryPolicy", region: region, body: map[string]any{"repositoryName": r.Name}}, &out)
		if err != nil && fetch.CodeOf(err) != "RepositoryPolicyNotFoundException" {
			s.fail("ecr:GetRepositoryPolicy", "repositories", r.Name, err)
			r.unread = true
		}
		r.policy = out.Text
		return r
	})
	return func() {
		for _, r := range found {
			if !strings.HasPrefix(r.Arn, "arn:") {
				continue
			}
			p := map[string]any{model.PropEncrypted: true}
			setEpoch(p, model.PropCreatedAt, r.CreatedAt)
			if r.Mutability != "" {
				p[model.PropAWSImmutableTags] = strings.HasPrefix(r.Mutability, "IMMUTABLE")
			}
			var setting *bool
			if r.ScanningConfig != nil {
				setting = r.ScanningConfig.OnPush
			}
			if scanned, known := registry.onPush(r.Name, setting); known {
				p[model.PropAWSScanOnPush] = scanned
			}
			id := s.node(model.NodeRegistry, r.Arn, r.Name, region, "AWS::ECR::Repository", p)
			resource := policy.Resource{Node: id, ARN: r.Arn, Account: s.account, Type: model.NodeRegistry, Unread: r.unread}
			if r.Encryption != nil {
				if r.Encryption.Type == "AES256" {
					s.b.Set(id, model.PropCustomerKey, false)
				} else {
					resource.KeyForData = s.usesKey(id, region, r.Encryption.Key)
				}
			}
			s.attach(resource, r.policy, "repositories", r.Name)
		}
	}
}
