package policy

import (
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	everyoneID = "identity:aws:*"
	outRoot    = "identity:aws:arn:aws:iam::444455556666:root"
	outRole    = "arn:aws:iam::444455556666:role/ci"
)

// flag gives a property as "true", "false" or "absent".
func flag(r Result, id, property string) string {
	v, ok := r.Properties[id][property].(bool)
	switch {
	case !ok:
		return "absent"
	case v:
		return "true"
	}
	return "false"
}

// froms lists who has an edge of a kind to a node, with "?" for conditional.
func froms(r Result, kind model.EdgeType, to string) []string {
	var out []string
	for _, e := range r.Edges {
		if e.To == to && e.Type == kind {
			from := e.From
			if model.Bool(e.Properties, model.PropConditional) {
				from = "?" + from
			}
			out = append(out, from)
		}
	}
	return out
}

func TestSharing(t *testing.T) {
	get := func(principal string, more ...string) []string {
		return s(allow("s3:GetObject", objs, append([]string{principal}, more...)...))
	}
	cases := []struct {
		name    string
		target  string
		policy  []string
		change  func(*Resource)
		public  string
		outside string
		readers []string
	}{
		{name: "no policy", public: "false", outside: "false"},
		{name: "everyone", policy: get(anyone), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "AWS star", policy: get(by("*")), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "everyone over TLS", policy: get(anyone, when("Bool", "aws:SecureTransport", "true")), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "everyone with a referer", policy: get(anyone, when("StringLike", "aws:Referer", "https://example.com/*")), public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "one address range", policy: get(anyone, when("IpAddress", "aws:SourceIp", "192.0.2.0/24")), public: "false", outside: "absent"},
		{name: "half the internet", policy: get(anyone, when("IpAddress", "aws:SourceIp", "0.0.0.0/1")), public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "every address but one range", policy: get(anyone, when("NotIpAddress", "aws:SourceIp", "192.0.2.0/24")), public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "blocked, with a condition nothing is known about", policy: get(anyone, when("StringEquals", "s3:ExistingObjectTag/team", "a")), change: func(r *Resource) { r.BlockAll = true }, public: "false", outside: "false"},
		{name: "one endpoint", policy: get(anyone, when("StringEquals", "aws:SourceVpce", "vpce-1")), public: "false", outside: "absent"},
		{name: "any endpoint but one", policy: get(anyone, when("StringNotEquals", "aws:SourceVpce", "vpce-1")), public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "an endpoint only if there is one", policy: get(anyone, when("StringEqualsIfExists", "aws:SourceVpce", "vpce-1")), public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "an organisation", policy: get(anyone, when("StringEquals", "aws:PrincipalOrgID", "o-abc")), public: "false", outside: "true"},
		{name: "own account only", policy: get(anyone, when("StringEquals", "aws:PrincipalAccount", own)), public: "false", outside: "false"},
		{name: "another account only", policy: get(anyone, when("StringEquals", "aws:PrincipalAccount", other)), public: "false", outside: "true", readers: []string{outRoot}},
		{name: "a service for another account", policy: get(anyone, when("StringEquals", "aws:SourceAccount", other)), public: "false", outside: "true"},
		{name: "a source ARN of this account", policy: get(anyone, when("ArnLike", "aws:SourceArn", "arn:aws:cloudtrail:*:111122223333:trail/*")), public: "false", outside: "false"},
		{name: "a source ARN of any account", policy: get(anyone, when("ArnLike", "aws:SourceArn", "arn:aws:sns:*:*:t")), public: "true", outside: "true"},
		{name: "a condition nothing is known about", policy: get(anyone, when("StringEquals", "s3:ExistingObjectTag/team", "a")), public: "absent", outside: "absent", readers: []string{"?" + everyoneID}},
		{name: "everyone but denied to all", policy: s(allow("s3:GetObject", objs, anyone), deny("s3:*", objs, anyone)), public: "false", outside: "false"},
		{name: "everyone, denied to all only without TLS", policy: s(allow("s3:GetObject", objs, anyone), deny("s3:*", objs, anyone, when("Bool", "aws:SecureTransport", "false"))), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "any account at all", policy: get(anyone, when("StringLike", "aws:PrincipalAccount", "*")), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "everyone may pull images", target: repo, policy: s(allow("ecr:BatchGetImage", "", anyone)), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "another account may pull images", target: repo, policy: s(allow("ecr:BatchGetImage", "", by(other))), public: "false", outside: "true", readers: []string{outRoot}},
		{name: "function open to its address", target: fn, policy: s(allow("lambda:InvokeFunctionUrl", fn, anyone, when("StringEquals", "lambda:FunctionUrlAuthType", "NONE"))),
			change: func(r *Resource) { r.FunctionURL = ptr("NONE") }, public: "true", outside: "true"},
		{name: "function for a service of this account", target: fn, policy: s(allow("lambda:InvokeFunction", fn, service("s3.amazonaws.com"), when("StringEquals", "aws:SourceAccount", own))), public: "false", outside: "false"},
		{name: "everyone, another action denied to all", policy: s(allow("s3:GetObject", objs, anyone), deny("s3:DeleteObject", objs, anyone)), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "NotPrincipal allow", policy: get(`"NotPrincipal":{"AWS":"` + rootOfOwn + `"}`), public: "true", outside: "true", readers: []string{everyoneID}},
		{name: "another account", policy: get(by(other)), public: "false", outside: "true", readers: []string{outRoot}},
		{name: "a role of another account", policy: get(by(outRole)), public: "false", outside: "true", readers: []string{node(outRole)}},
		{name: "own account", policy: get(by(rootOfOwn)), public: "false", outside: "false"},
		{name: "a service", policy: get(service("logging.s3.amazonaws.com")), public: "false", outside: "false"},
		{name: "public but blocked", policy: get(anyone), change: func(r *Resource) { r.BlockAll = true }, public: "false", outside: "false"},
		{name: "another account beside a blocked public grant", policy: s(allow("s3:GetObject", objs, anyone), allow("s3:GetObject", objs, by(other))),
			change: func(r *Resource) { r.BlockAll = true }, public: "false", outside: "false"},
		{name: "another account with the block on", policy: get(by(other)), change: func(r *Resource) { r.BlockAll = true }, public: "false", outside: "true", readers: []string{outRoot}},
		{name: "access control list", change: func(r *Resource) { r.ACLPublic = true }, public: "true", outside: "true", readers: []string{"?" + everyoneID}},
		{name: "access control list ignored", change: func(r *Resource) { r.ACLPublic, r.BlockACL = true, true }, public: "false", outside: "false"},
		{name: "policy not read", change: func(r *Resource) { r.Unread = true }, public: "absent", outside: "absent"},
		{name: "access list not read", policy: get(by(other)), change: func(r *Resource) { r.Unread = true }, public: "absent", outside: "absent", readers: []string{outRoot}},
		{name: "public under a KMS key", policy: get(anyone), change: func(r *Resource) { r.KeyForData = "key:aws:x" }, public: "true", outside: "true"},
		{name: "everyone may send to a queue", target: queue, policy: s(allow("sqs:SendMessage", queue, anyone)), public: "true", outside: "true"},
		{name: "database server", target: rds, public: "absent", outside: "absent"},
		{name: "parameter", target: param, public: "absent", outside: "absent"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target := c.target
			if target == "" {
				target = bucket
			}
			res := resource(t, target, c.policy)
			if c.change != nil {
				c.change(&res)
			}
			got := run(nil, res)
			if g := flag(got, res.Node, model.PropPublic); g != c.public {
				t.Errorf("public = %s, want %s", g, c.public)
			}
			if g := flag(got, res.Node, model.PropSharedOutside); g != c.outside {
				t.Errorf("shared_outside = %s, want %s", g, c.outside)
			}
			if g := froms(got, model.EdgeCanRead, res.Node); !slices.Equal(g, c.readers) {
				t.Errorf("readers = %v, want %v", g, c.readers)
			}
			if c.name == "everyone may send to a queue" && edge(got, everyoneID, model.EdgeCanWrite, res.Node) != "yes" {
				t.Errorf("no write from everyone: %+v", got.Edges)
			}
			for _, n := range got.Nodes {
				if !model.Bool(n.Properties, model.PropStub) || !model.Bool(n.Properties, model.PropExternal) {
					t.Errorf("node %s is not an external stub", n.ID)
				}
				if err := model.CheckProperties(n.Properties); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestBetweenAccountsBothSidesAllow(t *testing.T) {
	away := func(policy []string) Resource {
		r := resource(t, "arn:aws:s3:::theirs", policy)
		r.Account = other
		return r
	}
	get := s(allow("s3:GetObject", "arn:aws:s3:::theirs/*"))
	grant := func(to string) []string { return s(allow("s3:GetObject", "arn:aws:s3:::theirs/*", by(to))) }
	cases := []struct {
		name     string
		identity []string
		policy   []string
		want     string
	}{
		{"identity only", get, nil, "no"},
		{"resource only, naming the user", nil, grant(alice), "no"},
		{"both, naming the user", get, grant(alice), "yes"},
		{"both, naming the account", get, grant(own), "yes"},
		{"both, naming another", get, grant(app), "no"},
		{"their policy not read", get, nil, "no"},
	}
	for _, c := range cases {
		id := identity(t, alice, c.identity...)
		r := away(c.policy)
		r.Unread = c.name == "their policy not read"
		got := run([]Identity{id}, r)
		if g := edge(got, id.Node, model.EdgeCanRead, r.Node); g != c.want {
			t.Errorf("%s: %s, want %s", c.name, g, c.want)
		}
	}
}

func TestStoresUnderAKey(t *testing.T) {
	key := func(statements ...string) Resource { return resource(t, keyARN, statements) }
	delegating := allow("kms:*", "*", by(rootOfOwn))
	decrypt := allow("kms:Decrypt", "*")
	get := allow("s3:GetObject s3:PutObject", objs)
	cases := []struct {
		name     string
		identity []string
		key      *Resource
		read     string
	}{
		{"no decrypt", s(get), ptr(key(delegating)), "no"},
		{"decrypt through IAM", s(get, decrypt), ptr(key(delegating)), "yes"},
		{"decrypt from the key", s(get), ptr(key(allow("kms:Decrypt", "*", by(alice)))), "yes"},
		{"key keeps IAM out", s(get, decrypt), ptr(key(allow("kms:*", "*", by(app)))), "no"},
		{"only through S3", s(get), ptr(key(`{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"kms:ViaService":"s3.eu-west-1.amazonaws.com"}}}`)), "yes"},
		{"only through another service", s(get), ptr(key(allow("kms:Decrypt", "*", by("*"), when("StringEquals", "kms:ViaService", "ec2.eu-west-1.amazonaws.com")))), "no"},
		{"key not read", s(get, decrypt), nil, "maybe"},
		{"key policy not read", s(get, decrypt), &Resource{Node: key().Node, ARN: keyARN, Account: own, Type: model.NodeKey, Unread: true}, "maybe"},
	}
	for _, c := range cases {
		store := resource(t, bucket, nil)
		store.KeyForData = model.ResourceID(model.NodeKey, "aws", keyARN)
		id := identity(t, alice, c.identity...)
		resources := []Resource{store}
		if c.key != nil {
			resources = append(resources, *c.key)
		}
		got := run([]Identity{id}, resources...)
		if g := edge(got, id.Node, model.EdgeCanRead, store.Node); g != c.read {
			t.Errorf("%s: read = %s, want %s: %+v", c.name, g, c.read, got.Edges)
		}
		if g := edge(got, id.Node, model.EdgeCanWrite, store.Node); g != "yes" {
			t.Errorf("%s: write = %s", c.name, g)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestOutsidersUnderAKey(t *testing.T) {
	store := resource(t, bucket, s(allow("s3:GetObject", objs, by(other))))
	store.KeyForData = model.ResourceID(model.NodeKey, "aws", keyARN)
	closed := resource(t, keyARN, s(allow("kms:*", "*", by(rootOfOwn))))
	if g := froms(run(nil, store, closed), model.EdgeCanRead, store.Node); len(g) != 0 {
		t.Errorf("read without the key: %v", g)
	}
	open := resource(t, keyARN, s(allow("kms:Decrypt", "*", by(other))))
	if g := froms(run(nil, store, open), model.EdgeCanRead, store.Node); !slices.Equal(g, []string{outRoot}) {
		t.Errorf("readers = %v", g)
	}
}
