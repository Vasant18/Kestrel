package aws

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxLabel = 256
	maxID    = 2048
	maxTags  = 100
)

// scan is the state of one Scan. The fields below b are written only between
// rounds of reading, so that the reading goroutines may use them.
type scan struct {
	*Collector
	gaps      fetch.Gaps
	b         *model.Builder
	contained map[string]bool

	accountNode string
	region      string // where the calls about the whole account go
	regions     []string
	identities  []policy.Identity
	resources   []policy.Resource

	profiles     map[string]string   // instance profile ARN to role ARN
	keys         map[string]kmsKey   // by ARN, and by region and key id
	nets         map[string]*network // by region
	targetGroups map[string][]string // target group ARN to load balancer nodes
	accountBlock *publicBlock        // nil: not read
	auditBuckets []string
	trailsListed bool // every region listed its trails
	// unknown holds "node property" pairs that the reading showed to be
	// unknowable, so that the evaluation of policies does not answer them.
	unknown map[string]bool

	ebsDefault, threat, recording regionAnswers
}

// regionAnswers collects a yes or no of every region.
type regionAnswers struct {
	off     []string
	on      int
	unknown int
}

func (r *regionAnswers) add(region string, on, known bool) {
	switch {
	case !known:
		r.unknown++
	case !on:
		r.off = append(r.off, region)
	default:
		r.on++
	}
}

// set records whether the answer is yes in every region. One no is enough; a yes
// needs an answer from all of them, and at least one.
func (r *regionAnswers) set(s *scan, property, listProperty string) {
	slices.Sort(r.off)
	switch {
	case len(r.off) > 0:
		s.b.Set(s.accountNode, property, false)
		s.b.Set(s.accountNode, listProperty, r.off)
	case r.unknown == 0 && r.on > 0:
		s.b.Set(s.accountNode, property, true)
	}
}

// apply puts what was read into the graph. It runs on one goroutine.
type apply func()

type reader func(ctx context.Context, region string) apply

// Scan reads the account. An error means there is no scan; what could not be
// read is a warning in it.
func (c *Collector) Scan(ctx context.Context) (*model.Scan, error) {
	at := c.now()
	s := &scan{
		Collector: c, b: model.NewBuilder(), contained: map[string]bool{},
		profiles: map[string]string{}, keys: map[string]kmsKey{}, nets: map[string]*network{},
		targetGroups: map[string][]string{}, region: c.region, unknown: map[string]bool{},
	}
	s.gaps.Prefix = "aws"
	s.accountNode = model.ResourceID(model.NodeAccount, model.SourceAWS, c.account)
	s.b.Add(model.Node{ID: s.accountNode, Type: model.NodeAccount, Label: "AWS account " + c.account,
		Properties: map[string]any{model.PropProvider: model.SourceAWS, model.PropAccount: c.account, model.PropNativeType: "AWS::::Account"}})

	s.regions = s.discoverRegions(ctx)
	// A region the account does not have can not answer for the whole account.
	if len(c.regions) > 0 && !slices.Contains(s.regions, s.region) {
		if len(s.regions) > 0 {
			s.region = s.regions[0]
		} else {
			s.region = s.client.part.home
		}
	}
	s.readIAM(ctx)
	s.readAccountBlock(ctx)
	// Keys and networks come first: the other resources are judged with them.
	s.round(ctx, s.readKeys, s.readNetwork)
	s.round(ctx,
		s.readRDS, s.readDynamoDB, s.readLambda, s.readECS, s.readEKS, s.readECR,
		s.readSecrets, s.readQueues, s.readTopics,
		s.readGuardDuty, s.readConfig, s.readSageMaker, s.readBedrock,
	)
	s.readTrails(ctx)
	s.readBuckets(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.ebsDefault.set(s, model.PropAWSEBSDefault, model.PropAWSEBSDefaultOff)
	s.threat.set(s, model.PropAWSThreatDetection, model.PropAWSThreatOff)
	s.recording.set(s, model.PropAWSConfigRecording, model.PropAWSConfigOff)
	s.evaluate()
	return s.b.Scan(c.Source(), at, s.gaps.Warnings()), nil
}

// round runs each reader in every region, and then puts the answers in the graph
// in a fixed order.
func (s *scan) round(ctx context.Context, readers ...reader) {
	type task struct {
		read   reader
		region string
	}
	var tasks []task
	for _, r := range readers {
		for _, region := range s.regions {
			tasks = append(tasks, task{r, region})
		}
	}
	for _, do := range gather(ctx, tasks, func(ctx context.Context, t task) apply { return t.read(ctx, t.region) }) {
		if do != nil {
			do()
		}
	}
}

// discoverRegions returns the regions to scan: those the account has enabled,
// or those of them that were named.
func (s *scan) discoverRegions(ctx context.Context) []string {
	named := slices.Clone(s.Collector.regions)
	slices.Sort(named)
	named = slices.Compact(named)
	var out struct {
		Regions []struct {
			Name   string `xml:"regionName"`
			Status string `xml:"optInStatus"`
		} `xml:"regionInfo>item"`
	}
	err := s.client.xml(ctx, request{op: "ec2:DescribeRegions", region: s.region}, &out)
	var enabled []string
	for _, r := range out.Regions {
		if r.Status != "not-opted-in" && regionName.MatchString(r.Name) && partitionOf(r.Name).name == s.client.part.name {
			enabled = append(enabled, r.Name)
		}
	}
	slices.Sort(enabled)
	enabled = slices.Compact(enabled)
	if err == nil && len(enabled) == 0 {
		err = errors.New("no enabled region was listed")
	}
	switch {
	case err != nil && len(named) > 0:
		s.fail("ec2:DescribeRegions", "accounts", s.account, err)
		s.gaps.Say("the enabled regions are unknown, so the named regions were not checked")
		return named
	case err != nil:
		s.fail("ec2:DescribeRegions", "accounts", s.account, err)
		s.gaps.Say("the enabled regions are unknown, so only %s was scanned", s.region)
		return []string{s.region}
	case len(named) == 0:
		return enabled
	}
	return slices.DeleteFunc(named, func(region string) bool {
		if slices.Contains(enabled, region) {
			return false
		}
		s.gaps.Say("%s is not a region the account has enabled, so nothing of it was read", region)
		return true
	})
}

// notEverywhere are the services that some regions do not offer at all, so that
// an address that does not exist is their answer. Every other service is in
// every region, and one that can not be found was not read.
var notEverywhere = []string{"bedrock", "bedrock-agent", "sagemaker"}

// fail records what could not be read. A service that is not turned on, or not
// offered in a region, has nothing to read.
func (s *scan) fail(op, things, name string, err error) {
	service, _, _ := strings.Cut(op, ":")
	if err == nil || fetch.KindOf(err) == fetch.Off || absent(err) && slices.Contains(notEverywhere, service) {
		return
	}
	s.gaps.Add(operations[op].allow, things, name, err)
}

// arn names a resource of the scanned account.
func (s *scan) arn(service, region, resource string) string {
	return "arn:" + s.client.part.name + ":" + service + ":" + region + ":" + s.account + ":" + resource
}

func nodeID(t model.NodeType, arn string) string {
	return model.ResourceID(t, model.SourceAWS, model.Short(arn, maxID))
}

// node adds a resource of the account and returns its id.
func (s *scan) node(t model.NodeType, arn, label, region, native string, properties map[string]any) string {
	id := nodeID(t, arn)
	p := map[string]any{model.PropProvider: model.SourceAWS, model.PropAccount: s.account, model.PropNativeType: native}
	if region != "" {
		p[model.PropRegion] = region
	}
	maps.Copy(p, properties)
	s.b.Add(model.Node{ID: id, Type: t, Label: model.Short(label, maxLabel), Properties: p})
	if !s.contained[id] {
		s.contained[id] = true
		s.b.Link(s.accountNode, model.EdgeContains, id, nil)
	}
	return id
}

// stub names a resource that was not read.
func (s *scan) stub(t model.NodeType, arn string) string {
	id := nodeID(t, arn)
	label := arn
	if i := strings.LastIndexAny(arn, ":/"); i >= 0 && i < len(arn)-1 {
		label = arn[i+1:]
	}
	s.b.Add(model.Node{ID: id, Type: t, Label: model.Short(label, maxLabel),
		Properties: map[string]any{model.PropStub: true, model.PropProvider: model.SourceAWS}})
	return id
}

// runsAs links a resource to the role it holds.
func (s *scan) runsAs(from, role string) {
	if !strings.HasPrefix(role, "arn:") {
		return
	}
	id := nodeID(model.NodeIdentity, role)
	if _, known := s.b.Node(id); !known {
		s.stub(model.NodeIdentity, role)
	}
	s.b.Link(from, model.EdgeRunsAs, id, nil)
}

// expose records that a resource is reachable from any address.
func (s *scan) expose(id string, ports []string) {
	s.b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	s.b.Link(model.InternetID, model.EdgeExposes, id, map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
}

type tag struct {
	Key   string `xml:"key" json:"key"`
	Value string `xml:"value" json:"value"`
}

// tagList writes tags as "key=value". A value that looks like a secret is left
// out.
func tagList(tags []tag) []string {
	var out []string
	for _, t := range tags[:min(len(tags), maxTags)] {
		value := t.Value
		if classify.IsSecret(t.Key, value) || classify.KeyID(value) != "" {
			value = "[hidden]"
		}
		out = append(out, model.Short(t.Key, 128)+"="+model.Short(value, maxLabel))
	}
	slices.Sort(out)
	return out
}

func nameTag(tags []tag, fallback string) string {
	for _, t := range tags {
		if t.Key == "Name" && t.Value != "" {
			return t.Value
		}
	}
	return fallback
}

// stamp writes a time of an answer as RFC 3339, or "" when it is none.
func stamp(text string) string {
	t, ok := parseTime(text)
	if !ok {
		return ""
	}
	return model.FormatTime(t)
}

func setTime(p map[string]any, property, text string) {
	if v := stamp(text); v != "" {
		p[property] = v
	}
}

// epoch writes a time the JSON services give as seconds.
func setEpoch(p map[string]any, property string, seconds json.Number) {
	if t, ok := fromEpoch(seconds); ok {
		p[property] = model.FormatTime(t)
	}
}

// evaluate works out what the policies allow and adds it to the graph. What the
// provider itself said about a resource is not changed.
func (s *scan) evaluate() {
	result := policy.Evaluate(policy.Input{
		Account: s.account, Partition: s.client.part.name, Identities: s.identities, Resources: s.resources,
	})
	for _, n := range result.Nodes {
		s.b.Add(n)
	}
	for _, e := range result.Edges {
		s.b.Link(e.From, e.Type, e.To, e.Properties)
	}
	for _, id := range slices.Sorted(maps.Keys(result.Properties)) {
		node, ok := s.b.Node(id)
		if !ok {
			continue
		}
		for name, value := range result.Properties[id] {
			// A role can have subjects from its trust policy and from Pod Identity.
			if name == model.PropFederatedSubjects {
				s.addSubjects(id, model.Strings(map[string]any{name: value}, name)...)
				continue
			}
			if _, said := node.Properties[name]; !said && !s.unknown[id+" "+name] {
				s.b.Set(id, name, value)
			}
		}
	}
	s.markAnyServiceAccount()
	for _, w := range result.Warnings {
		s.gaps.Say("%s", strings.TrimPrefix(w, "aws: "))
	}
}

// addSubjects adds to who may become a role with a token.
func (s *scan) addSubjects(id string, subjects ...string) {
	node, ok := s.b.Node(id)
	if !ok {
		return
	}
	all := append(slices.Clone(model.Strings(node.Properties, model.PropFederatedSubjects)), subjects...)
	slices.Sort(all)
	s.b.Set(id, model.PropFederatedSubjects, slices.Compact(all))
}

// markAnyServiceAccount finds the roles that trust the issuer of an EKS cluster
// without naming a service account, so that every one in that cluster may use
// them.
func (s *scan) markAnyServiceAccount() {
	for _, n := range s.b.Nodes() {
		if n.Type != model.NodeIdentity || model.String(n.Properties, model.PropIdentityKind) != model.IdentityRole || model.Bool(n.Properties, model.PropStub) ||
			s.unknown[n.ID+" "+model.PropAWSAnyServiceAccount] {
			continue
		}
		any := slices.ContainsFunc(model.Strings(n.Properties, model.PropFederatedSubjects), func(subject string) bool {
			issuer, pattern, _ := strings.Cut(subject, " ")
			return strings.HasPrefix(issuer, "oidc.eks.") &&
				slices.Contains([]string{"*", "system:serviceaccount:*", "system:serviceaccount:*:*"}, pattern)
		})
		s.b.Set(n.ID, model.PropAWSAnyServiceAccount, any)
	}
}

// document reads a policy. One that can not be read makes what it would allow
// unknown.
func (s *scan) document(text, things, name string) (*policy.Document, bool) {
	d, err := policy.Parse(text)
	if err != nil {
		s.gaps.Add("understanding a policy", things, name, errors.New("it has a form that is not known"))
		return nil, false
	}
	return &d, true
}
