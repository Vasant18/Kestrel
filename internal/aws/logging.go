package aws

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

func (s *scan) readGuardDuty(ctx context.Context, region string) apply {
	var detectors []string
	type listPage struct {
		IDs  []string `json:"detectorIds"`
		Next string   `json:"nextToken"`
	}
	err := restPages(ctx, s, region, "guardduty:ListDetectors", nil, "nextToken", "maxResults", "50", func(p *listPage) string {
		detectors = append(detectors, p.IDs...)
		return p.Next
	})
	known, on := err == nil, false
	s.fail("guardduty:ListDetectors", "regions", region, err)
	// A service that the account has not subscribed to watches nothing.
	if fetch.KindOf(err) == fetch.Off {
		known = true
	}
	for _, id := range detectors {
		var out struct {
			Status string `json:"status"`
		}
		if err := s.client.json(ctx, request{op: "guardduty:GetDetector", region: region, args: []string{id}}, &out); err != nil {
			s.fail("guardduty:GetDetector", "regions", region, err)
			known = false
			continue
		}
		on = on || out.Status == "ENABLED"
	}
	return func() { s.threat.add(region, on, known || on) }
}

func (s *scan) readConfig(ctx context.Context, region string) apply {
	var out struct {
		Recorders []struct {
			Recording bool `json:"recording"`
		} `json:"ConfigurationRecordersStatus"`
	}
	err := s.client.json(ctx, request{op: "config:DescribeConfigurationRecorderStatus", region: region}, &out)
	s.fail("config:DescribeConfigurationRecorderStatus", "regions", region, err)
	recording := false
	for _, r := range out.Recorders {
		recording = recording || r.Recording
	}
	// A service that is not turned on records nothing.
	known := err == nil || fetch.KindOf(err) == fetch.Off
	return func() { s.recording.add(region, recording, known) }
}

type trail struct {
	Name, TrailARN, HomeRegion, S3BucketName, KmsKeyId string
	IsMultiRegionTrail, IsOrganizationTrail            bool
	LogFileValidationEnabled                           *bool

	logging, everything bool
	known               bool // status and selectors were both read
}

type fieldSelector struct {
	Field     string
	Equals    []string
	NotEquals []string
}

type eventSelector struct {
	ReadWriteType                 string
	IncludeManagementEvents       bool
	ExcludeManagementEventSources []string
}

// recordsAll tells whether a trail records every management event: reads and
// writes, from every service.
func recordsAll(selectors []eventSelector, advanced []struct{ FieldSelectors []fieldSelector }) bool {
	for _, s := range selectors {
		if s.IncludeManagementEvents && s.ReadWriteType == "All" && len(s.ExcludeManagementEventSources) == 0 {
			return true
		}
	}
	return slices.ContainsFunc(advanced, func(a struct{ FieldSelectors []fieldSelector }) bool {
		management := false
		for _, f := range a.FieldSelectors {
			if f.Field != "eventCategory" || !slices.Equal(f.Equals, []string{"Management"}) {
				return false // any further field leaves events out
			}
			management = true
		}
		return management
	})
}

// readTrails finds whether a trail records the management events of all regions.
func (s *scan) readTrails(ctx context.Context) {
	type answer struct {
		trails []trail
		err    error
	}
	listedIn := gather(ctx, s.regions, func(ctx context.Context, region string) answer {
		var out struct {
			Trails []trail `json:"trailList"`
		}
		err := s.client.json(ctx, request{op: "cloudtrail:DescribeTrails", region: region, body: map[string]any{"includeShadowTrails": true}}, &out)
		s.fail("cloudtrail:DescribeTrails", "regions", region, err)
		return answer{out.Trails, err}
	})
	// A list of trails is complete when every region answered, and there was one.
	s.trailsListed = len(listedIn) > 0
	found := map[string]trail{}
	for _, a := range listedIn {
		s.trailsListed = s.trailsListed && (a.err == nil || fetch.KindOf(a.err) == fetch.Off)
		for _, t := range a.trails {
			if strings.HasPrefix(t.TrailARN, "arn:") && regionName.MatchString(t.HomeRegion) {
				found[t.TrailARN] = t
			}
		}
	}
	var all []trail
	for _, arn := range slices.Sorted(maps.Keys(found)) {
		all = append(all, found[arn])
	}
	all = gather(ctx, all, func(ctx context.Context, t trail) trail {
		var status struct{ IsLogging bool }
		if err := s.client.json(ctx, request{op: "cloudtrail:GetTrailStatus", region: t.HomeRegion, body: map[string]any{"Name": t.TrailARN}}, &status); err != nil {
			s.fail("cloudtrail:GetTrailStatus", "trails", t.Name, err)
			return t
		}
		var events struct {
			EventSelectors         []eventSelector
			AdvancedEventSelectors []struct{ FieldSelectors []fieldSelector }
		}
		if err := s.client.json(ctx, request{op: "cloudtrail:GetEventSelectors", region: t.HomeRegion, body: map[string]any{"TrailName": t.TrailARN}}, &events); err != nil {
			s.fail("cloudtrail:GetEventSelectors", "trails", t.Name, err)
			return t
		}
		t.logging, t.known = status.IsLogging, true
		t.everything = recordsAll(events.EventSelectors, events.AdvancedEventSelectors)
		return t
	})

	complete := s.trailsListed
	var covering, encrypted, validated, validationUnknown bool
	for _, t := range all {
		complete = complete && t.known
		if t.S3BucketName != "" {
			s.auditBuckets = append(s.auditBuckets, t.S3BucketName)
		}
		if !t.known || !t.logging || !t.everything || !t.IsMultiRegionTrail {
			continue
		}
		covering = true
		encrypted = encrypted || t.KmsKeyId != ""
		if t.LogFileValidationEnabled == nil {
			validationUnknown = true
		} else {
			validated = validated || *t.LogFileValidationEnabled
		}
	}
	switch {
	case covering:
		s.b.Set(s.accountNode, model.PropAWSAuditTrail, true)
		s.b.Set(s.accountNode, model.PropAWSAuditEncrypted, encrypted)
		if validated || !validationUnknown {
			s.b.Set(s.accountNode, model.PropLogValidation, validated)
		}
	case complete:
		s.b.Set(s.accountNode, model.PropAWSAuditTrail, false)
	}
}

type notebook struct {
	Name string `json:"NotebookInstanceName"`
	ARN  string `json:"NotebookInstanceArn"`

	read                                 bool
	DirectInternetAccess, RootAccess     string
	KmsKeyID                             string `json:"KmsKeyId"`
	RoleArn                              string
	InstanceMetadataServiceConfiguration *struct {
		Minimum string `json:"MinimumInstanceMetadataServiceVersion"`
	}
}

type endpointSummary struct {
	Name    string      `json:"EndpointName"`
	ARN     string      `json:"EndpointArn"`
	Status  string      `json:"EndpointStatus"`
	Created json.Number `json:"CreationTime"`
}

func (s *scan) readSageMaker(ctx context.Context, region string) apply {
	var notebooks []notebook
	type notebookPage struct {
		Items []notebook `json:"NotebookInstances"`
		Next  string     `json:"NextToken"`
	}
	err := jsonPages(ctx, s, region, "sagemaker:ListNotebookInstances", "NextToken", map[string]any{"MaxResults": 100}, func(p *notebookPage) string {
		notebooks = append(notebooks, p.Items...)
		return p.Next
	})
	s.fail("sagemaker:ListNotebookInstances", "regions", region, err)
	notebooks = gather(ctx, notebooks, func(ctx context.Context, n notebook) notebook {
		full := n
		if err := s.client.json(ctx, request{op: "sagemaker:DescribeNotebookInstance", region: region, body: map[string]any{"NotebookInstanceName": n.Name}}, &full); err != nil {
			s.fail("sagemaker:DescribeNotebookInstance", "notebooks", n.Name, err)
			return n
		}
		full.read = true
		return full
	})
	var endpoints []endpointSummary
	type endpointPage struct {
		Items []endpointSummary `json:"Endpoints"`
		Next  string            `json:"NextToken"`
	}
	err = jsonPages(ctx, s, region, "sagemaker:ListEndpoints", "NextToken", map[string]any{"MaxResults": 100}, func(p *endpointPage) string {
		endpoints = append(endpoints, p.Items...)
		return p.Next
	})
	s.fail("sagemaker:ListEndpoints", "regions", region, err)
	return func() {
		for _, n := range notebooks {
			if !strings.HasPrefix(n.ARN, "arn:") {
				continue
			}
			p := map[string]any{model.PropAISystem: true}
			if n.read {
				if n.DirectInternetAccess != "" {
					p[model.PropAWSDirectInternet] = n.DirectInternetAccess == "Enabled"
				}
				if n.RootAccess != "" {
					p[model.PropAWSRootAccess] = n.RootAccess == "Enabled"
				}
				p[model.PropCustomerKey] = n.KmsKeyID != ""
				if m := n.InstanceMetadataServiceConfiguration; m != nil {
					p[model.PropAWSIMDSv2] = m.Minimum == "2"
				}
			}
			id := s.node(model.NodeAIService, n.ARN, n.Name, region, "AWS::SageMaker::NotebookInstance", p)
			s.runsAs(id, n.RoleArn)
		}
		for _, e := range endpoints {
			if !strings.HasPrefix(e.ARN, "arn:") {
				continue
			}
			p := map[string]any{model.PropAISystem: true, model.PropStatus: strings.ToLower(model.Short(e.Status, 32))}
			setEpoch(p, model.PropCreatedAt, e.Created)
			s.node(model.NodeAIService, e.ARN, e.Name, region, "AWS::SageMaker::Endpoint", p)
		}
	}
}

type agent struct {
	ID        string `json:"agentId"`
	Name      string `json:"agentName"`
	Status    string `json:"agentStatus"`
	read      bool
	arn, role string
	guarded   bool
}

type customModel struct {
	ARN     string `json:"modelArn"`
	Name    string `json:"modelName"`
	Created string `json:"creationTime"`
}

func (s *scan) readBedrock(ctx context.Context, region string) apply {
	var models []customModel
	type modelPage struct {
		Items []customModel `json:"modelSummaries"`
		Next  string        `json:"nextToken"`
	}
	err := restPages(ctx, s, region, "bedrock:ListCustomModels", nil, "nextToken", "maxResults", "100", func(p *modelPage) string {
		models = append(models, p.Items...)
		return p.Next
	})
	if absent(err) {
		return nil
	}
	s.fail("bedrock:ListCustomModels", "regions", region, err)

	var agents []agent
	err = pages(ctx, func(token string) (string, error) {
		body := map[string]any{"maxResults": 100}
		if token != "" {
			body["nextToken"] = token
		}
		var out struct {
			Agents []agent `json:"agentSummaries"`
			Next   string  `json:"nextToken"`
		}
		if err := s.client.json(ctx, request{op: "bedrock-agent:ListAgents", region: region, body: body}, &out); err != nil {
			return "", err
		}
		agents = append(agents, out.Agents...)
		return out.Next, nil
	})
	s.fail("bedrock-agent:ListAgents", "regions", region, err)
	agents = gather(ctx, agents, func(ctx context.Context, a agent) agent {
		var out struct {
			Agent struct {
				ARN       string `json:"agentArn"`
				Role      string `json:"agentResourceRoleArn"`
				Guardrail *struct {
					ID string `json:"guardrailIdentifier"`
				} `json:"guardrailConfiguration"`
			} `json:"agent"`
		}
		if err := s.client.json(ctx, request{op: "bedrock-agent:GetAgent", region: region, args: []string{a.ID}}, &out); err != nil {
			s.fail("bedrock-agent:GetAgent", "agents", a.ID, err)
			return a
		}
		a.read, a.arn, a.role = true, out.Agent.ARN, out.Agent.Role
		a.guarded = out.Agent.Guardrail != nil && out.Agent.Guardrail.ID != ""
		return a
	})

	// Whether model calls are logged matters where models or agents of the
	// account are.
	var logged *bool
	if len(models)+len(agents) > 0 {
		var out struct {
			Config *struct {
				CloudWatch *struct{ LogGroupName string } `json:"cloudWatchConfig"`
				S3         *struct{ BucketName string }   `json:"s3Config"`
			} `json:"loggingConfig"`
		}
		if err := s.client.json(ctx, request{op: "bedrock:GetModelInvocationLoggingConfiguration", region: region}, &out); err != nil {
			s.fail("bedrock:GetModelInvocationLoggingConfiguration", "regions", region, err)
		} else {
			on := out.Config != nil && (out.Config.CloudWatch != nil || out.Config.S3 != nil)
			logged = &on
		}
	}
	return func() {
		for _, a := range agents {
			p := map[string]any{model.PropAISystem: true, model.PropStatus: strings.ToLower(model.Short(a.Status, 32))}
			if a.read {
				p[model.PropAWSGuardrail] = a.guarded
			}
			arn := a.arn
			if !strings.HasPrefix(arn, "arn:") {
				arn = s.arn("bedrock", region, "agent/"+a.ID)
			}
			id := s.node(model.NodeAIService, arn, a.Name, region, "AWS::Bedrock::Agent", p)
			s.runsAs(id, a.role)
		}
		for _, m := range models {
			if !strings.HasPrefix(m.ARN, "arn:") {
				continue
			}
			p := map[string]any{model.PropAISystem: true}
			setTime(p, model.PropCreatedAt, m.Created)
			s.node(model.NodeAIService, m.ARN, m.Name, region, "AWS::Bedrock::CustomModel", p)
		}
		if logged != nil {
			s.node(model.NodeAIService, s.arn("bedrock", region, "model-invocation-logging"), "Bedrock model call logging in "+region, region,
				"AWS::Bedrock::ModelInvocationLogging", map[string]any{model.PropAISystem: true, model.PropAWSModelLogging: *logged})
		}
	}
}
