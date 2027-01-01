package aws

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/model"
)

// jsonPages reads every page of a json list. token names the field of the request
// that asks for the next page.
func jsonPages[T any](ctx context.Context, s *scan, region, op, token string, in map[string]any, take func(*T) string) error {
	return pages(ctx, func(next string) (string, error) {
		body := map[string]any{}
		for k, v := range in {
			body[k] = v
		}
		if next != "" {
			body[token] = next
		}
		var out T
		if err := s.client.json(ctx, request{op: op, region: region, body: body}, &out); err != nil {
			return "", err
		}
		return take(&out), nil
	})
}

// restPages reads every page of a rest list.
func restPages[T any](ctx context.Context, s *scan, region, op string, args []string, tokenParam, sizeParam string, size string, take func(*T) string) error {
	return pages(ctx, func(next string) (string, error) {
		query := url.Values{}
		if size != "" {
			query.Set(sizeParam, size)
		}
		if next != "" {
			query.Set(tokenParam, next)
		}
		var out T
		if err := s.client.json(ctx, request{op: op, region: region, args: args, query: query}, &out); err != nil {
			return "", err
		}
		return take(&out), nil
	})
}

type kmsKey struct {
	node     string // "" for a key AWS manages
	customer bool
}

type keyFacts struct {
	id, arn  string
	read     bool
	manager  string
	state    string
	spec     string
	origin   string
	created  json.Number
	rotation *bool
	policy   string
	unread   bool
}

// rotatable tells whether AWS can rotate a key: only a symmetric one with
// material of AWS's own.
func (k keyFacts) rotatable() bool {
	return (k.spec == "SYMMETRIC_DEFAULT" || k.spec == "") && (k.origin == "AWS_KMS" || k.origin == "")
}

func (s *scan) readKeys(ctx context.Context, region string) apply {
	var found []keyFacts
	type listPage struct {
		Keys []struct {
			ID  string `json:"KeyId"`
			ARN string `json:"KeyArn"`
		}
		NextMarker string
		Truncated  bool
	}
	err := jsonPages(ctx, s, region, "kms:ListKeys", "Marker", map[string]any{"Limit": 1000}, func(p *listPage) string {
		for _, k := range p.Keys {
			found = append(found, keyFacts{id: k.ID, arn: k.ARN})
		}
		if !p.Truncated {
			return ""
		}
		return p.NextMarker
	})
	s.fail("kms:ListKeys", "regions", region, err)
	found = gather(ctx, found, func(ctx context.Context, k keyFacts) keyFacts {
		var out struct {
			KeyMetadata struct {
				KeyManager, KeyState, KeySpec, Origin string
				CreationDate                          json.Number
			}
		}
		in := map[string]any{"KeyId": k.id}
		if err := s.client.json(ctx, request{op: "kms:DescribeKey", region: region, body: in}, &out); err != nil {
			s.fail("kms:DescribeKey", "keys", k.id, err)
			return k
		}
		m := out.KeyMetadata
		k.read, k.manager, k.state, k.spec, k.origin, k.created = true, m.KeyManager, m.KeyState, m.KeySpec, m.Origin, m.CreationDate
		if k.manager != "CUSTOMER" {
			return k
		}
		if k.rotatable() && k.state == "Enabled" {
			var rotation struct{ KeyRotationEnabled *bool }
			if err := s.client.json(ctx, request{op: "kms:GetKeyRotationStatus", region: region, body: in}, &rotation); err != nil {
				s.fail("kms:GetKeyRotationStatus", "keys", k.id, err)
			} else {
				k.rotation = rotation.KeyRotationEnabled
			}
		}
		var p struct{ Policy string }
		if err := s.client.json(ctx, request{op: "kms:GetKeyPolicy", region: region, body: map[string]any{"KeyId": k.id, "PolicyName": "default"}}, &p); err != nil {
			s.fail("kms:GetKeyPolicy", "keys", k.id, err)
			k.unread = true
		}
		k.policy = p.Policy
		return k
	})
	return func() {
		for _, k := range found {
			if !k.read {
				continue
			}
			info := kmsKey{customer: k.manager == "CUSTOMER"}
			if info.customer {
				p := map[string]any{model.PropStatus: strings.ToLower(k.state), model.PropActive: k.state == "Enabled"}
				setEpoch(p, model.PropCreatedAt, k.created)
				if k.rotation != nil {
					p[model.PropRotation] = *k.rotation
				}
				p[model.PropAWSRotatable] = k.rotatable()
				info.node = s.node(model.NodeKey, k.arn, k.id, region, "AWS::KMS::Key", p)
				resource := policy.Resource{Node: info.node, ARN: k.arn, Account: s.account, Type: model.NodeKey, Unread: k.unread}
				if k.policy != "" {
					if d, ok := s.document(k.policy, "keys", k.id); ok {
						resource.Policy = d
					} else {
						resource.Unread = true
					}
				}
				s.resources = append(s.resources, resource)
			}
			s.keys[k.arn], s.keys[region+" "+k.id] = info, info
		}
	}
}

// usesKey records with which key a resource is encrypted, and returns the node of
// a customer's key.
func (s *scan) usesKey(id, region, ref string) string {
	if ref == "" {
		return ""
	}
	if strings.Contains(ref, "alias/aws/") {
		s.b.Set(id, model.PropCustomerKey, false)
		return ""
	}
	key, ok := s.keys[ref]
	if !ok {
		key, ok = s.keys[region+" "+ref]
	}
	switch {
	case ok:
		s.b.Set(id, model.PropCustomerKey, key.customer)
		if key.node != "" {
			s.b.Link(id, model.EdgeUsesKey, key.node, nil)
		}
		return key.node
	case strings.Contains(ref, "alias/"):
		// An alias that AWS did not make names a key of a customer.
		s.b.Set(id, model.PropCustomerKey, true)
	}
	return ""
}

// attach reads the policy of a resource for the access evaluation.
func (s *scan) attach(r policy.Resource, text, things, name string) {
	if text != "" {
		if d, ok := s.document(text, things, name); ok {
			r.Policy = d
		} else {
			r.Unread = true
		}
	}
	s.resources = append(s.resources, r)
}

type secretFacts struct {
	ARN, Name, KmsKeyID string
	RotationEnabled     *bool
	LastRotatedDate     json.Number
	LastAccessedDate    json.Number
	CreatedDate         json.Number
	policy              string
	unread              bool
}

func (s *scan) readSecrets(ctx context.Context, region string) apply {
	var found []secretFacts
	type listPage struct {
		SecretList []secretFacts
		NextToken  string
	}
	err := jsonPages(ctx, s, region, "secretsmanager:ListSecrets", "NextToken", map[string]any{"MaxResults": 100}, func(p *listPage) string {
		found = append(found, p.SecretList...)
		return p.NextToken
	})
	s.fail("secretsmanager:ListSecrets", "regions", region, err)
	found = gather(ctx, found, func(ctx context.Context, f secretFacts) secretFacts {
		var out struct{ ResourcePolicy string }
		if err := s.client.json(ctx, request{op: "secretsmanager:GetResourcePolicy", region: region, body: map[string]any{"SecretId": f.ARN}}, &out); err != nil {
			s.fail("secretsmanager:GetResourcePolicy", "secrets", f.Name, err)
			f.unread = true
		}
		f.policy = out.ResourcePolicy
		return f
	})
	return func() {
		for _, f := range found {
			if !strings.HasPrefix(f.ARN, "arn:") {
				continue
			}
			// Secrets Manager encrypts every secret.
			p := map[string]any{model.PropEncrypted: true}
			// Without the field the secret has never had rotation set up.
			p[model.PropRotation] = f.RotationEnabled != nil && *f.RotationEnabled
			setEpoch(p, model.PropRotatedAt, f.LastRotatedDate)
			setEpoch(p, model.PropLastUsedAt, f.LastAccessedDate)
			setEpoch(p, model.PropCreatedAt, f.CreatedDate)
			id := s.node(model.NodeSecretStore, f.ARN, f.Name, region, "AWS::SecretsManager::Secret", p)
			key := f.KmsKeyID
			if key == "" {
				key = "alias/aws/secretsmanager"
			}
			s.attach(policy.Resource{Node: id, ARN: f.ARN, Account: s.account, Type: model.NodeSecretStore,
				Unread: f.unread, KeyForData: s.usesKey(id, region, key)}, f.policy, "secrets", f.Name)
		}
	}
}

type queueFacts struct {
	url        string
	attributes map[string]string // nil when they could not be read
}

func (s *scan) readQueues(ctx context.Context, region string) apply {
	var urls []string
	type listPage struct {
		QueueUrls []string
		NextToken string
	}
	err := jsonPages(ctx, s, region, "sqs:ListQueues", "NextToken", map[string]any{"MaxResults": 1000}, func(p *listPage) string {
		urls = append(urls, p.QueueUrls...)
		return p.NextToken
	})
	s.fail("sqs:ListQueues", "regions", region, err)
	found := gather(ctx, urls, func(ctx context.Context, u string) queueFacts {
		var out struct{ Attributes map[string]string }
		in := map[string]any{"QueueUrl": u, "AttributeNames": []string{"All"}}
		if err := s.client.json(ctx, request{op: "sqs:GetQueueAttributes", region: region, body: in}, &out); err != nil {
			s.fail("sqs:GetQueueAttributes", "queues", lastPart(u), err)
		}
		return queueFacts{u, out.Attributes}
	})
	return func() {
		for _, q := range found {
			name := lastPart(q.url)
			arn := q.attributes["QueueArn"]
			if !strings.HasPrefix(arn, "arn:") {
				arn = s.arn("sqs", region, name)
			}
			p := map[string]any{}
			known := q.attributes != nil
			if known {
				key := q.attributes["KmsMasterKeyId"]
				p[model.PropEncrypted] = key != "" || q.attributes["SqsManagedSseEnabled"] == "true"
				transport(p, q.attributes["Policy"], arn, "sqs:SendMessage", "sqs:ReceiveMessage")
			}
			id := s.node(model.NodeQueue, arn, name, region, "AWS::SQS::Queue", p)
			resource := policy.Resource{Node: id, ARN: arn, Account: s.account, Type: model.NodeQueue, Unread: !known}
			if key := q.attributes["KmsMasterKeyId"]; key != "" {
				resource.KeyForData = s.usesKey(id, region, key)
			} else if p[model.PropEncrypted] == true {
				s.b.Set(id, model.PropCustomerKey, false)
			}
			s.attach(resource, q.attributes["Policy"], "queues", name)
		}
	}
}

// transport records whether a policy refuses requests without TLS.
func transport(p map[string]any, text, arn string, actions ...string) {
	if text == "" {
		p[model.PropTLSRequired] = false
		return
	}
	if list, ok := statements(text); ok {
		if required, known := requiresTLS(list, actions, []string{arn}); known {
			p[model.PropTLSRequired] = required
		}
	}
}

func lastPart(text string) string {
	return text[strings.LastIndexAny(text, "/:")+1:]
}

type topicFacts struct {
	arn        string
	attributes map[string]string
}

func (s *scan) readTopics(ctx context.Context, region string) apply {
	var arns []string
	err := pages(ctx, func(token string) (string, error) {
		form := url.Values{}
		if token != "" {
			form.Set("NextToken", token)
		}
		var out struct {
			ARNs []string `xml:"ListTopicsResult>Topics>member>TopicArn"`
			Next string   `xml:"ListTopicsResult>NextToken"`
		}
		if err := s.client.xml(ctx, request{op: "sns:ListTopics", region: region, form: form}, &out); err != nil {
			return "", err
		}
		arns = append(arns, out.ARNs...)
		return out.Next, nil
	})
	s.fail("sns:ListTopics", "regions", region, err)
	found := gather(ctx, arns, func(ctx context.Context, arn string) topicFacts {
		var out struct {
			Entries []struct {
				Key   string `xml:"key"`
				Value string `xml:"value"`
			} `xml:"GetTopicAttributesResult>Attributes>entry"`
		}
		if err := s.client.xml(ctx, request{op: "sns:GetTopicAttributes", region: region, form: url.Values{"TopicArn": {arn}}}, &out); err != nil {
			s.fail("sns:GetTopicAttributes", "topics", lastPart(arn), err)
			return topicFacts{arn: arn}
		}
		f := topicFacts{arn: arn, attributes: map[string]string{}}
		for _, e := range out.Entries {
			f.attributes[e.Key] = e.Value
		}
		return f
	})
	return func() {
		for _, t := range found {
			if !strings.HasPrefix(t.arn, "arn:") {
				continue
			}
			p := map[string]any{}
			known := t.attributes != nil
			if known {
				p[model.PropEncrypted] = t.attributes["KmsMasterKeyId"] != ""
				transport(p, t.attributes["Policy"], t.arn, "sns:Publish")
			}
			id := s.node(model.NodeQueue, t.arn, lastPart(t.arn), region, "AWS::SNS::Topic", p)
			resource := policy.Resource{Node: id, ARN: t.arn, Account: s.account, Type: model.NodeQueue, Unread: !known}
			if key := t.attributes["KmsMasterKeyId"]; key != "" {
				resource.KeyForData = s.usesKey(id, region, key)
			}
			s.attach(resource, t.attributes["Policy"], "topics", lastPart(t.arn))
		}
	}
}
