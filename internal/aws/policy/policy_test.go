package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestParse(t *testing.T) {
	plain := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":["arn:aws:s3:::a+b/*"]}}`
	want, err := Parse(plain)
	if err != nil || len(want.statements) != 1 || want.statements[0].resources[0] != "arn:aws:s3:::a+b/*" {
		t.Fatalf("%v %+v", err, want)
	}
	// IAM encodes a space as %20 and may leave a plus sign as it is.
	encoded := strings.ReplaceAll(url.QueryEscape(plain), "%2B", "+")
	got, err := Parse(encoded)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("URL-encoded: %v %+v", err, got)
	}
	for name, text := range map[string]string{
		"values as lists and one": `{"Statement":[{"Effect":"Deny","Principal":{"AWS":["1","2"],"Service":"a"},"NotAction":["a:B"],"NotResource":"*","Condition":{"Bool":{"k":true},"StringEquals":{"j":["a","b"]}}}]}`,
		"an empty list":           `{"Statement":[]}`,
		"a canonical user":        `{"Statement":{"Effect":"Allow","Principal":{"CanonicalUser":"abc"},"Action":"*"}}`,
	} {
		if _, err := Parse(text); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := strings.Repeat("a", maxValue+1)
	many := `["` + strings.Repeat(`a","`, maxValues) + `a"]`
	for name, text := range map[string]string{
		"empty":                   "",
		"not JSON":                "hello",
		"bad encoding":            "%7B%zz",
		"a list":                  `[]`,
		"null":                    `null`,
		"no statement":            `{"Version":"2012-10-17"}`,
		"statement is null":       `{"Statement":null}`,
		"statement is a string":   `{"Statement":"x"}`,
		"unknown element":         `{"Statements":[]}`,
		"unknown in a statement":  `{"Statement":{"Effect":"Allow","Action":"*","Resources":"*"}}`,
		"no effect":               `{"Statement":{"Action":"*"}}`,
		"effect in another case":  `{"Statement":{"Effect":"allow","Action":"*"}}`,
		"no action":               `{"Statement":{"Effect":"Allow","Resource":"*"}}`,
		"both actions":            `{"Statement":{"Effect":"Allow","Action":"*","NotAction":"*"}}`,
		"both resources":          `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","NotResource":"*"}}`,
		"empty resource":          `{"Statement":{"Effect":"Allow","Action":"*","Resource":[]}}`,
		"a number in an object":   `{"Statement":{"Effect":"Allow","Action":{"a":1}}}`,
		"both principals":         `{"Statement":{"Effect":"Allow","Action":"*","Principal":"*","NotPrincipal":"*"}}`,
		"principal is a name":     `{"Statement":{"Effect":"Allow","Action":"*","Principal":"arn:aws:iam::111122223333:root"}}`,
		"principal of no kind":    `{"Statement":{"Effect":"Allow","Action":"*","Principal":{}}}`,
		"unknown principal kind":  `{"Statement":{"Effect":"Allow","Action":"*","Principal":{"Aws":"*"}}}`,
		"condition is a string":   `{"Statement":{"Effect":"Allow","Action":"*","Condition":"x"}}`,
		"an operator with no key": `{"Statement":{"Effect":"Allow","Action":"*","Condition":{"StringEquals":null}}}`,
		"condition value object":  `{"Statement":{"Effect":"Allow","Action":"*","Condition":{"Bool":{"k":{}}}}}`,
		"a value too long":        `{"Statement":{"Effect":"Allow","Action":"` + long + `"}}`,
		"too many values":         `{"Statement":{"Effect":"Allow","Action":` + many + `}}`,
		"too many statements":     `{"Statement":[` + strings.Repeat(`{"Effect":"Allow","Action":"*"},`, maxStatements) + `{"Effect":"Allow","Action":"*"}]}`,
		"too large":               `{"Statement":[]}` + strings.Repeat(" ", maxDocument),
		"cut off":                 `{"Statement":[{"Effect":"Allow"`,
		"nested without end":      strings.Repeat(`{"Statement":`, 20000),
	} {
		d, err := Parse(text)
		if err == nil {
			t.Errorf("%s: read as %+v", name, d)
		} else if len(err.Error()) > 200 {
			t.Errorf("%s: long error", name)
		}
	}
}

func TestMatching(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"*", "anything:at:all", true},
		{"arn:aws:s3:::a/*", "arn:aws:s3:::a/b:c/d", true},
		{"arn:aws:*", "arn:aws:iam::111122223333:role/x", true},
		{"arn:aws:iam::*:role/*", "arn:aws:iam::111122223333:role/a/b", true},
		{"arn:aws:iam::*:role/a", "arn:aws:iam::111122223333:user/x:role/a", false},
		{"arn:aws:sqs:*:111122223333:q", "arn:aws:sqs:eu-west-1:444455556666:x:111122223333:q", false},
		{"arn:aws:s3:::a", "arn:aws:s3:::ab", false},
		{"arn:aws:s3:::a?", "arn:aws:s3:::a", false},
		{"arn:aws:s3:::*a*a*b", "arn:aws:s3:::aaaaaaaaab", true},
	}
	for _, c := range cases {
		if got := matchARN(c.pattern, c.value); got != c.want {
			t.Errorf("matchARN(%q, %q) = %v", c.pattern, c.value, got)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"arn:aws:s3:::b/*", "arn:aws:s3:::*/public/*", true},
		{"arn:aws:s3:::b/*", "arn:aws:s3:::?/x", true},
		{"arn:aws:s3:::b/*", "arn:aws:s3:::c/*", false},
		{"arn:aws:s3:::b/*", "arn:aws:s3:::b", false},
		{"*x", "y*", true},
		{"a?c", "abd", false},
	} {
		w, ok, _ := witness(c.a, c.b)
		if ok != c.want || ok && (!glob(c.a, w) || !glob(c.b, w)) {
			t.Errorf("witness(%q, %q) = %q, %v", c.a, c.b, w, ok)
		}
	}
}

func manyBuckets(t *testing.T, n int) []Resource {
	var out []Resource
	for i := range n {
		out = append(out, resource(t, fmt.Sprintf("arn:aws:s3:::b%04d", i), nil))
	}
	return out
}

func TestManyStoresBecomeOneEdge(t *testing.T) {
	id := identity(t, alice, allow("s3:GetObject", "*"), allow("secretsmanager:GetSecretValue", "*"))
	account := "account:aws:" + own
	resources := append(manyBuckets(t, maxStores), resource(t, secret, nil))
	got := run([]Identity{id}, resources...)
	if len(got.Edges) != maxStores+1 || edge(got, id.Node, model.EdgeCanRead, account) != "no" {
		t.Fatalf("%d stores: %d edges", maxStores, len(got.Edges))
	}
	resources = append(resources, resource(t, "arn:aws:s3:::one-more", nil))
	got = run([]Identity{id}, resources...)
	if len(got.Edges) != 2 || edge(got, id.Node, model.EdgeCanRead, account) != "yes" {
		t.Fatalf("over the limit: %+v", got.Edges)
	}
	for _, e := range got.Edges {
		if e.To == account && (model.String(e.Properties, model.PropAllOf) != string(model.NodeBucket) || model.String(e.Properties, model.PropVia) != "s3:GetObject") {
			t.Errorf("account edge: %v", e.Properties)
		}
	}
	// A bucket of another account is not part of this account's edge.
	away := resource(t, "arn:aws:s3:::theirs", s(allow("s3:GetObject", "*", by(alice))))
	away.Account = other
	got = run([]Identity{id}, append(resources, away)...)
	if edge(got, id.Node, model.EdgeCanRead, away.Node) != "yes" {
		t.Errorf("no edge of its own to the other account's bucket")
	}
}

func TestWhoGetsReadEdges(t *testing.T) {
	get := allow("s3:GetObject", "*")
	res := resource(t, bucket, nil)
	linked := "arn:aws:iam::111122223333:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX"
	cases := []struct {
		id   Identity
		want string
	}{
		{identity(t, alice, get), "yes"},
		{identity(t, "arn:aws:iam::111122223333:group/ops", get), "no"},
		{role(t, linked, s(trustStmt(service("ec2.amazonaws.com"))), get), "no"},
		{identity(t, linked, get), "no"}, // its trust was not read
		{role(t, app, s(trustStmt(service("backup.amazonaws.com"))), get), "no"},
		{role(t, app, s(trustStmt(service("ec2.amazonaws.com"))), get), "yes"},
		{role(t, app, s(trustStmt(service("eks-fargate-pods.amazonaws.com"))), get), "yes"},
		{role(t, app, s(trustStmt(by(other))), get), "yes"},
		{role(t, app, s(web(eks)), get), "yes"},
		{identity(t, app, get), "yes"}, // its trust was not read
		{identity(t, rootOfOwn), "yes"},
	}
	for _, c := range cases {
		got := run([]Identity{c.id}, res)
		if g := edge(got, c.id.Node, model.EdgeCanRead, res.Node); g != c.want {
			t.Errorf("%s: %s, want %s", c.id.ARN, g, c.want)
		}
	}
}

func TestImagesNeedNoKey(t *testing.T) {
	id := identity(t, alice, allow("ecr:*", "*"))
	res := resource(t, repo, nil)
	res.KeyForData = "key:aws:not-read"
	if g := edge(run([]Identity{id}, res), id.Node, model.EdgeCanRead, res.Node); g != "yes" {
		t.Errorf("pull = %s", g)
	}
}

func TestAdministrators(t *testing.T) {
	all := allow("*", "*")
	account := "account:aws:" + own
	user := identity(t, alice, all)
	group := identity(t, "arn:aws:iam::111122223333:group/ops", all)
	root := identity(t, rootOfOwn)
	careful := identity(t, app, allow("*", "*", when("Bool", "aws:MultiFactorAuthPresent", "true")))
	got := run([]Identity{user, group, root, careful})
	for id, want := range map[string]string{user.Node: "yes", group.Node: "no", root.Node: "yes", careful.Node: "maybe"} {
		if g := edge(got, id, model.EdgeControls, account); g != want {
			t.Errorf("%s controls: %s, want %s", id, g, want)
		}
	}
	for id, want := range map[string]string{user.Node: "true", group.Node: "true", root.Node: "true", careful.Node: "absent"} {
		if g := flag(got, id, model.PropAdmin); g != want {
			t.Errorf("%s admin: %s, want %s", id, g, want)
		}
	}
}

func TestUnreadIsNotNo(t *testing.T) {
	quiet := identity(t, alice, allow("s3:GetObject", "*"))
	quiet.Unread = true
	loud := identity(t, app, allow("*", "*"))
	loud.Unread = true
	got := run([]Identity{quiet, loud})
	if a, e := flag(got, quiet.Node, model.PropAdmin), flag(got, quiet.Node, model.PropEscalates); a != "absent" || e != "absent" {
		t.Errorf("unread: admin %s, escalates %s", a, e)
	}
	if a := flag(got, loud.Node, model.PropAdmin); a != "true" {
		t.Errorf("an administrator by what was read: %s", a)
	}
	// A role whose trust was not read gets no trust properties.
	r := identity(t, roleARN)
	r.Unread = true
	got = run([]Identity{r})
	if g := flag(got, r.Node, model.PropAssumableByAnyone); g != "absent" || len(got.Warnings) == 0 {
		t.Errorf("assumable %s, warnings %v", g, got.Warnings)
	}
	res := resource(t, bucket, nil)
	res.Unread = true
	if got = run(nil, res); len(got.Warnings) == 0 {
		t.Error("no warning for a policy that was not read")
	}
}

// A small account with a bit of everything.
func sample(t testing.TB) Input {
	store := resource(t, bucket, s(allow("s3:GetObject", objs, by(other)), allow("s3:GetObject", objs, anyone)))
	store.KeyForData = model.ResourceID(model.NodeKey, "aws", keyARN)
	return Input{Account: own, Partition: "aws", Identities: []Identity{
		identity(t, alice, allow("*", "*")),
		role(t, app, s(trustStmt(anyone), trustStmt(by(other)), web(github), trustStmt(service("lambda.amazonaws.com"))), allow("iam:* lambda:*", "*")),
		role(t, roleARN, s(trustStmt(by(alice))), allow("s3:*", "*", when("Bool", "aws:MultiFactorAuthPresent", "true")), allow("s3:ListBucket", "*")),
	}, Resources: []Resource{store, resource(t, keyARN, s(allow("kms:*", "*", by(rootOfOwn)))), resource(t, secret, nil), resource(t, table, nil)}}
}

func TestSameInputSameResult(t *testing.T) {
	first := Evaluate(sample(t))
	want, _ := json.Marshal(first)
	for range 30 {
		in := sample(t)
		slices.Reverse(in.Identities)
		slices.Reverse(in.Resources)
		got, _ := json.Marshal(Evaluate(in))
		if string(got) != string(want) {
			t.Fatalf("the result changed:\n%s\n%s", want, got)
		}
	}
	for _, n := range first.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Error(err)
		}
	}
	for id, p := range first.Properties {
		if err := model.CheckProperties(p); err != nil {
			t.Error(id, err)
		}
	}
	for _, e := range first.Edges {
		if err := model.CheckProperties(e.Properties); err != nil || !model.KnownEdgeType(e.Type) || e.From == e.To {
			t.Error(e, err)
		}
		if model.Bool(e.Properties, model.PropConditional) != (model.String(e.Properties, model.PropCondition) != "") {
			t.Errorf("a condition without text, or text without one: %+v", e)
		}
		if model.String(e.Properties, model.PropVia) == "" {
			t.Errorf("no via: %+v", e)
		}
	}
	if len(first.Edges) < 10 {
		t.Errorf("only %d edges", len(first.Edges))
	}
}

func TestConditionTextHasKeysAndNoValues(t *testing.T) {
	r := role(t, roleARN, s(trustStmt(by(other), when("StringEquals", "sts:ExternalId", "do-not-print-me"))))
	got := Evaluate(Input{Account: own, Identities: []Identity{r}})
	if len(got.Edges) != 1 || model.String(got.Edges[0].Properties, model.PropCondition) != "sts:ExternalId" {
		t.Fatalf("%+v", got.Edges)
	}
	out, _ := json.Marshal(got)
	if strings.Contains(string(out), "do-not-print-me") {
		t.Error("the value of a condition is in the result")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"1"}}}]}`)
	f.Add(`%7B%22Statement%22%3A%7B%22Effect%22%3A%22Deny%22%2C%22NotAction%22%3A%22s3%3A%2A%22%7D%7D`)
	f.Add(`{"Statement":{"Effect":"Allow","NotPrincipal":{"Federated":"x"},"Action":"sts:*","Resource":"arn:aws:s3:::${aws:username}/${"}}`)
	f.Fuzz(func(t *testing.T, text string) {
		d, err := Parse(text)
		if err != nil {
			if len(d.statements) != 0 {
				t.Fatal("statements with an error")
			}
			return
		}
		if len(d.statements) > 20 {
			return
		}
		// Whatever can be read can be judged.
		user := Identity{Node: node(alice), ARN: alice, Kind: model.IdentityUser, Policies: []Document{d}, Boundary: &d}
		r := Identity{Node: node(app), ARN: app, Kind: model.IdentityRole, Policies: []Document{d}, Trust: &d}
		store := Resource{Node: "bucket:aws:" + bucket, ARN: bucket, Type: model.NodeBucket, Policy: &d}
		Evaluate(Input{Account: own, Identities: []Identity{user, r}, Resources: []Resource{store}})
	})
}

func FuzzMatching(f *testing.F) {
	f.Add("arn:aws:s3:::*/a?", "arn:aws:s3:::b/ab")
	f.Add("*a*a*", "aaa")
	f.Add("a:b:c:d:e:f:*", "a:b")
	f.Fuzz(func(t *testing.T, pattern, value string) {
		if len(pattern) > 200 || len(value) > 200 {
			return
		}
		// glob agrees with the same pattern written as a regular expression.
		if isASCII(pattern) && isASCII(value) {
			expr := strings.NewReplacer(`\*`, `.*`, `\?`, `.`).Replace(regexp.QuoteMeta(pattern))
			if want := regexp.MustCompile(`(?s)^` + expr + `$`).MatchString(value); glob(pattern, value) != want {
				t.Fatalf("glob(%q, %q) != %v", pattern, value, want)
			}
		}
		// What matches part by part matches as a whole.
		if matchARN(pattern, value) && !glob(pattern, value) {
			t.Fatalf("matchARN(%q, %q) is wider than glob", pattern, value)
		}
		if w, ok, _ := witness(pattern, value); ok && (!glob(pattern, w) || !glob(value, w)) {
			t.Fatalf("witness(%q, %q) = %q does not match both", pattern, value, w)
		}
		if isASCII(value) && !strings.ContainsAny(value, "*?\x01") && glob(pattern, value) {
			if _, ok, complete := witness(pattern, value); !ok && complete {
				t.Fatalf("witness(%q, %q) found nothing", pattern, value)
			}
		}
	})
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func TestTwoTypesOfManyStores(t *testing.T) {
	account := "account:aws:" + own
	resources := manyBuckets(t, maxStores+1)
	for i := range maxStores + 1 {
		resources = append(resources, resource(t, fmt.Sprintf("arn:aws:secretsmanager:eu-west-1:111122223333:secret:s%d", i), nil))
	}
	id := identity(t, alice, allow("s3:GetObject", "*"), allow("secretsmanager:GetSecretValue", "*"))
	types := map[string]bool{}
	got := run([]Identity{id}, resources...)
	for _, e := range got.Edges {
		types[model.String(e.Properties, model.PropAllOf)] = e.To == account
	}
	if len(got.Edges) != 2 || !types["BUCKET"] || !types["SECRET_STORE"] {
		t.Errorf("%d edges, %v", len(got.Edges), types)
	}
}

// One edge for all stores says all of them can be read, and as surely as the one
// that is least sure.
func TestTheOneEdgeDoesNotClaimTooMuch(t *testing.T) {
	account := "account:aws:" + own
	all := identity(t, alice, allow("s3:GetObject", "*"))
	stores := manyBuckets(t, maxStores+2)

	stores[7].Policy = docPtr(t, s(deny("s3:*", "*", anyone)))
	got := run([]Identity{all}, stores...)
	if len(got.Edges) != maxStores+1 || edge(got, all.Node, model.EdgeCanRead, account) != "no" || edge(got, all.Node, model.EdgeCanRead, stores[7].Node) != "no" {
		t.Errorf("one store refuses: %d edges", len(got.Edges))
	}

	stores[7].Policy = docPtr(t, s(deny("s3:*", "*", anyone, when("StringNotEquals", "aws:SourceVpce", "vpce-1"))))
	got = run([]Identity{all}, stores...)
	if len(got.Edges) != 1 || edge(got, all.Node, model.EdgeCanRead, account) != "maybe" {
		t.Errorf("one store has a condition: %d edges, %+v", len(got.Edges), got.Edges[0])
	}
}
