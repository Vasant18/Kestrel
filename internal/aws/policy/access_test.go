package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	own   = "111122223333"
	other = "444455556666"

	alice  = "arn:aws:iam::111122223333:user/alice"
	app    = "arn:aws:iam::111122223333:role/team/app"
	bucket = "arn:aws:s3:::data"
	objs   = bucket + "/*"
	keyARN = "arn:aws:kms:eu-west-1:111122223333:key/k1"
	secret = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db-AbCdEf"
	table  = "arn:aws:dynamodb:eu-west-1:111122223333:table/orders"
	queue  = "arn:aws:sqs:eu-west-1:111122223333:jobs"
	topic  = "arn:aws:sns:eu-west-1:111122223333:news"
	param  = "arn:aws:ssm:eu-west-1:111122223333:parameter/app/db"
	repo   = "arn:aws:ecr:eu-west-1:111122223333:repository/shop"
	fn     = "arn:aws:lambda:eu-west-1:111122223333:function:hook"
	rds    = "arn:aws:rds:eu-west-1:111122223333:db:main"

	rootOfOwn = "arn:aws:iam::111122223333:root"
)

// stmt writes one statement. Actions are separated by spaces; more is further
// JSON members.
func stmt(effect, actions, resource string, more ...string) string {
	list, _ := json.Marshal(strings.Fields(actions))
	out := `{"Effect":"` + effect + `","Action":` + string(list)
	if resource != "" {
		r, _ := json.Marshal(resource)
		out += `,"Resource":` + string(r)
	}
	for _, m := range more {
		out += "," + m
	}
	return out + "}"
}

func allow(actions, resource string, more ...string) string {
	return stmt("Allow", actions, resource, more...)
}

func deny(actions, resource string, more ...string) string {
	return stmt("Deny", actions, resource, more...)
}

func when(operator, key string, values ...string) string {
	v, _ := json.Marshal(values)
	return `"Condition":{"` + operator + `":{"` + key + `":` + string(v) + `}}`
}

func by(arn string) string    { return `"Principal":{"AWS":"` + arn + `"}` }
func service(s string) string { return `"Principal":{"Service":"` + s + `"}` }

const anyone = `"Principal":"*"`

func doc(t testing.TB, statements ...string) Document {
	t.Helper()
	d, err := Parse(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	if err != nil {
		t.Fatalf("%v in %v", err, statements)
	}
	return d
}

func docPtr(t testing.TB, statements []string) *Document {
	t.Helper()
	if statements == nil {
		return nil
	}
	d := doc(t, statements...)
	return &d
}

func s(statements ...string) []string { return statements }

func identity(t testing.TB, arn string, statements ...string) Identity {
	t.Helper()
	p := principalOf(arn)
	id := Identity{
		Node: model.ResourceID(model.NodeIdentity, "aws", arn), ARN: arn, Account: own,
		Kind: p.kind,
	}
	if strings.HasSuffix(arn, ":root") {
		id.Kind = model.IdentityRoot
	}
	if strings.Contains(arn, ":group/") {
		id.Kind = model.IdentityGroup
	}
	if len(statements) > 0 {
		id.Policies = []Document{doc(t, statements...)}
	}
	return id
}

func resource(t testing.TB, arn string, statements []string) Resource {
	t.Helper()
	kinds := map[string]model.NodeType{
		"s3": model.NodeBucket, "kms": model.NodeKey, "secretsmanager": model.NodeSecretStore,
		"ssm": model.NodeSecretStore, "dynamodb": model.NodeDatabase, "rds": model.NodeDatabase,
		"sqs": model.NodeQueue, "sns": model.NodeQueue, "ecr": model.NodeRegistry, "lambda": model.NodeFunction,
	}
	kind := kinds[strings.Split(arn, ":")[2]]
	return Resource{Node: model.ResourceID(kind, "aws", arn), ARN: arn, Account: own, Type: kind, Policy: docPtr(t, statements)}
}

func run(identities []Identity, resources ...Resource) Result {
	return Evaluate(Input{Account: own, Partition: "aws", Identities: identities, Resources: resources})
}

// edge gives "yes", "maybe" or "no" for an edge of a result.
func edge(r Result, from string, kind model.EdgeType, to string) string {
	for _, e := range r.Edges {
		if e.From == from && e.To == to && e.Type == kind {
			if model.Bool(e.Properties, model.PropConditional) {
				return "maybe"
			}
			return "yes"
		}
	}
	return "no"
}

func node(arn string) string { return model.ResourceID(model.NodeIdentity, "aws", arn) }

type accessCase struct {
	name     string
	who      string // alice when empty
	identity []string
	boundary []string
	target   string // the bucket when empty
	policy   []string
	read     string
	write    string // "" is "no"
}

var getData = s(allow("s3:GetObject", objs))

var accessCases = []accessCase{
	// identity policies
	{name: "nothing allows", read: "no"},
	{name: "get on objects", identity: getData, read: "yes"},
	{name: "put is write only", identity: s(allow("s3:PutObject", objs)), read: "no", write: "yes"},
	{name: "everything", identity: s(allow("*", "*")), read: "yes", write: "yes"},
	{name: "bucket ARN is not its objects", identity: s(allow("s3:GetObject", bucket)), read: "no"},
	{name: "a prefix of the objects", identity: s(allow("s3:GetObject", bucket+"/public/*")), read: "yes"},
	{name: "one object", identity: s(allow("s3:GetObject", bucket+"/report.csv")), read: "yes"},
	{name: "action names have no case", identity: s(allow("S3:getobject", objs)), read: "yes"},
	{name: "star in an action", identity: s(allow("s3:Get*", "*")), read: "yes"},
	{name: "question mark in an action", identity: s(allow("s3:?etObject", "*")), read: "yes"},
	{name: "question mark is one character", identity: s(allow("s3:Get?", "*")), read: "no"},
	{name: "resource has case", identity: s(allow("s3:GetObject", "arn:aws:s3:::DATA/*")), read: "no"},
	{name: "question mark in a resource", identity: s(allow("s3:GetObject", "arn:aws:s3:::dat?/*")), read: "yes"},
	{name: "another bucket", identity: s(allow("s3:GetObject", "arn:aws:s3:::other/*")), read: "no"},
	{name: "a name that starts alike", identity: s(allow("s3:GetObject", "arn:aws:s3:::data-archive/*")), read: "no"},
	{name: "another partition", identity: s(allow("s3:GetObject", "arn:aws-cn:s3:::data/*")), read: "no"},
	{name: "a statement that names no resource", identity: s(allow("s3:GetObject", "")), read: "no"},
	{name: "another action", identity: s(allow("s3:GetObjectTagging", objs)), read: "no"},

	// deny
	{name: "deny wins", identity: s(allow("s3:*", "*"), deny("s3:GetObject", "*")), read: "no", write: "yes"},
	{name: "deny of a prefix leaves the rest", identity: s(allow("s3:GetObject", objs), deny("s3:GetObject", bucket+"/secret/*")), read: "yes"},
	{name: "deny of all that was allowed", identity: s(allow("s3:GetObject", bucket+"/p/*"), deny("s3:GetObject", bucket+"/p/*")), read: "no"},
	{name: "deny wider than the allow", identity: s(allow("s3:GetObject", bucket+"/p/*"), deny("s3:*", "*")), read: "no"},
	{name: "deny of another service", identity: s(allow("s3:GetObject", objs), deny("ec2:*", "*")), read: "yes"},

	// NotAction and NotResource
	{name: "NotAction allows the rest", identity: s(`{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`), read: "yes", write: "yes"},
	{name: "NotAction leaves s3 out", identity: s(`{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}`), read: "no"},
	{name: "deny NotAction", identity: s(allow("*", "*"), `{"Effect":"Deny","NotAction":"s3:GetObject","Resource":"*"}`), read: "yes"},
	{name: "NotResource leaves this bucket out", identity: s(`{"Effect":"Allow","Action":"s3:GetObject","NotResource":"arn:aws:s3:::data/*"}`), read: "no"},
	{name: "NotResource leaves another out", identity: s(`{"Effect":"Allow","Action":"s3:GetObject","NotResource":"arn:aws:s3:::other/*"}`), read: "yes"},
	{name: "deny NotResource spares this bucket", identity: s(allow("s3:GetObject", "*"), `{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::data/*"}`), read: "yes"},
	{name: "deny NotResource hits this bucket", identity: s(allow("s3:GetObject", "*"), `{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::other/*"}`), read: "no"},

	// permission boundaries
	{name: "boundary leaves it out", identity: getData, boundary: s(allow("ec2:*", "*")), read: "no"},
	{name: "boundary has it too", identity: getData, boundary: s(allow("s3:*", "*")), read: "yes"},
	{name: "boundary alone grants nothing", boundary: s(allow("s3:*", "*")), read: "no"},
	{name: "boundary deny", identity: getData, boundary: s(allow("*", "*"), deny("s3:*", "*")), read: "no"},
	{name: "boundary condition", identity: getData, boundary: s(allow("*", "*", when("IpAddress", "aws:SourceIp", "192.0.2.0/24"))), read: "maybe"},
	{name: "resource names a user past the boundary", identity: getData, boundary: s(allow("ec2:*", "*")),
		policy: s(allow("s3:GetObject", objs, by(alice))), read: "yes"},
	{name: "resource names a role inside its boundary", who: app, identity: getData, boundary: s(allow("ec2:*", "*")),
		policy: s(allow("s3:GetObject", objs, by(app))), read: "no"},

	// policy on the resource, inside one account
	{name: "resource names the user", policy: s(allow("s3:GetObject", objs, by(alice))), read: "yes"},
	{name: "resource names the role", who: app, policy: s(allow("s3:GetObject", objs, by(app))), read: "yes"},
	{name: "resource names someone else", policy: s(allow("s3:GetObject", objs, by(app))), read: "no"},
	{name: "account root leaves it to IAM", policy: s(allow("s3:GetObject", objs, by(rootOfOwn))), read: "no"},
	{name: "account id leaves it to IAM", policy: s(allow("s3:GetObject", objs, by(own))), read: "no"},
	{name: "account root and IAM", identity: getData, policy: s(allow("s3:GetObject", objs, by(rootOfOwn))), read: "yes"},
	{name: "resource allows everyone", policy: s(allow("s3:GetObject", objs, anyone)), read: "yes"},
	{name: "a service principal is not the user", policy: s(allow("s3:GetObject", objs, service("cloudtrail.amazonaws.com"))), read: "no"},
	{name: "resource deny beats IAM", identity: getData, policy: s(deny("s3:*", objs, anyone)), read: "no"},
	{name: "resource deny of the account", identity: getData, policy: s(deny("s3:*", objs, by(own))), read: "no"},
	{name: "resource deny of another user", identity: getData, policy: s(deny("s3:*", objs, by(app))), read: "yes"},
	{name: "NotPrincipal deny spares user and account", identity: getData,
		policy: s(deny("s3:*", objs, `"NotPrincipal":{"AWS":["`+alice+`","`+rootOfOwn+`"]}`)), read: "yes"},
	{name: "NotPrincipal deny of the others", identity: getData,
		policy: s(deny("s3:*", objs, `"NotPrincipal":{"AWS":["`+app+`","`+rootOfOwn+`"]}`)), read: "no"},
	{name: "NotPrincipal deny with only the account", identity: getData,
		policy: s(deny("s3:*", objs, `"NotPrincipal":{"AWS":"`+rootOfOwn+`"}`)), read: "maybe"},
	{name: "NotPrincipal deny without a match", identity: getData,
		policy: s(deny("s3:*", objs, `"NotPrincipal":{"AWS":"arn:aws:iam::444455556666:root"}`)), read: "no"},
	{name: "NotPrincipal deny without the account", identity: getData,
		policy: s(deny("s3:*", objs, `"NotPrincipal":{"AWS":"`+alice+`"}`)), read: "maybe"},

	// conditions
	{name: "source address", identity: s(allow("s3:GetObject", objs, when("IpAddress", "aws:SourceIp", "192.0.2.0/24"))), read: "maybe"},
	{name: "every source address", identity: s(allow("s3:GetObject", objs, when("IpAddress", "aws:SourceIp", "0.0.0.0/0"))), read: "yes"},
	{name: "second factor", identity: s(allow("s3:GetObject", objs, when("Bool", "aws:MultiFactorAuthPresent", "true"))), read: "maybe"},
	{name: "TLS is the sender's choice", identity: s(allow("s3:GetObject", objs, when("Bool", "aws:SecureTransport", "true"))), read: "yes"},
	{name: "deny of plain HTTP does not matter", identity: getData, policy: s(deny("s3:*", objs, anyone, when("Bool", "aws:SecureTransport", "false"))), read: "yes"},
	{name: "deny without a second factor", identity: s(allow("s3:GetObject", objs), deny("*", "*", when("BoolIfExists", "aws:MultiFactorAuthPresent", "false"))), read: "maybe"},
	{name: "deny outside an endpoint", identity: getData, policy: s(deny("s3:*", objs, anyone, when("StringNotEquals", "aws:SourceVpce", "vpce-1"))), read: "maybe"},
	{name: "a key nothing is known about", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalTag/team", "a"))), read: "maybe"},
	{name: "own account", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalAccount", own))), read: "yes"},
	{name: "another account", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalAccount", other))), read: "no"},
	{name: "organisation", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalOrgID", "o-abc"))), read: "maybe"},
	{name: "source account is absent from a direct call", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:SourceAccount", own))), read: "no"},
	{name: "source account IfExists", identity: s(allow("s3:GetObject", objs, when("StringEqualsIfExists", "aws:SourceAccount", own))), read: "yes"},
	{name: "negated on an absent key", identity: s(allow("s3:GetObject", objs, when("StringNotEquals", "aws:SourceArn", "x"))), read: "yes"},
	{name: "for any value of an absent key", identity: s(allow("s3:GetObject", objs, when("ForAnyValue:StringEquals", "aws:SourceAccount", own))), read: "no"},
	{name: "for all values of an absent key", identity: s(allow("s3:GetObject", objs, when("ForAllValues:StringEquals", "aws:SourceAccount", other))), read: "yes"},
	{name: "for all values of a present key", identity: s(allow("s3:GetObject", objs, when("ForAllValues:StringEquals", "aws:PrincipalAccount", other))), read: "no"},
	{name: "key must be absent", identity: s(allow("s3:GetObject", objs, when("Null", "aws:SourceArn", "true"))), read: "yes"},
	{name: "key must be present", identity: s(allow("s3:GetObject", objs, when("Null", "aws:SourceArn", "false"))), read: "no"},
	{name: "principal ARN pattern", identity: getData, policy: s(deny("s3:*", objs, anyone, when("ArnNotLike", "aws:PrincipalArn", "arn:aws:iam::111122223333:user/*"))), read: "yes"},
	{name: "principal ARN pattern elsewhere", identity: getData, policy: s(deny("s3:*", objs, anyone, when("ArnNotLike", "aws:PrincipalArn", "arn:aws:iam::111122223333:role/*"))), read: "no"},
	{name: "user name", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:username", "alice"))), read: "yes"},
	{name: "a role has no user name", who: app, identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:username", "alice"))), read: "no"},
	{name: "principal type", who: app, identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalType", "AssumedRole"))), read: "yes"},
	{name: "ignoring case", identity: s(allow("s3:GetObject", objs, when("StringEqualsIgnoreCase", "aws:username", "ALICE"))), read: "yes"},
	{name: "string equals has case", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:username", "ALICE"))), read: "no"},
	{name: "unknown operator", identity: s(allow("s3:GetObject", objs, when("NumericLessThan", "aws:PrincipalAccount", "5"))), read: "maybe"},
	{name: "variable in a value", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:PrincipalAccount", "${aws:ResourceAccount}"))), read: "maybe"},
	{name: "resource account", identity: s(allow("s3:GetObject", objs, when("StringEquals", "aws:ResourceAccount", own))), read: "yes"},
	{name: "every condition has to hold", identity: s(allow("s3:GetObject", objs, `"Condition":{"StringEquals":{"aws:PrincipalAccount":"444455556666"},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`)), read: "no"},
	{name: "variable for the user's own folder", identity: s(allow("s3:GetObject", bucket+"/home/${aws:username}/*")), read: "yes"},
	{name: "variable nothing is known about", identity: s(allow("s3:GetObject", bucket+"/${aws:PrincipalTag/team}/*")), read: "maybe"},
	{name: "a certain statement beats a conditional one", identity: s(allow("s3:GetObject", objs, when("Bool", "aws:MultiFactorAuthPresent", "true")), allow("s3:GetObject", objs)), read: "yes"},

	// KMS keys
	{name: "key hands the choice to IAM", identity: s(allow("kms:Decrypt", "*")), target: keyARN,
		policy: s(allow("kms:*", "*", by(rootOfOwn))), read: "yes"},
	{name: "key does not hand it over", identity: s(allow("kms:*", "*")), target: keyARN,
		policy: s(allow("kms:*", "*", by(app))), read: "no"},
	{name: "key with no policy", identity: s(allow("kms:*", "*")), target: keyARN, read: "no"},
	{name: "key names the user", target: keyARN, policy: s(allow("kms:Decrypt", "*", by(alice))), read: "yes"},
	{name: "key delegates but IAM is silent", target: keyARN, policy: s(allow("kms:*", "*", by(rootOfOwn))), read: "no"},
	{name: "key hands over only one permission", identity: s(allow("kms:*", "*")), target: keyARN,
		policy: s(allow("kms:DisableKey", "*", by(rootOfOwn))), read: "no", write: "yes"},
	{name: "key deny", identity: s(allow("kms:*", "*")), target: keyARN,
		policy: s(allow("kms:*", "*", by(rootOfOwn)), deny("kms:*", "*", by(alice))), read: "no"},

	// other kinds
	{name: "secret", identity: s(allow("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:*:*:secret:db-??????")), target: secret, read: "yes"},
	{name: "secret write", identity: s(allow("secretsmanager:PutSecretValue", "*")), target: secret, read: "no", write: "yes"},
	{name: "table", identity: s(allow("dynamodb:Scan", table)), target: table, read: "yes"},
	{name: "table write", identity: s(allow("dynamodb:DeleteItem", "*")), target: table, read: "no", write: "yes"},
	{name: "queue", identity: s(allow("sqs:ReceiveMessage", queue)), target: queue, read: "yes"},
	{name: "queue send", identity: s(allow("sqs:SendMessage", queue)), target: queue, read: "no", write: "yes"},
	{name: "topic", identity: s(allow("sns:Publish", topic)), target: topic, read: "no", write: "yes"},
	{name: "parameter", identity: s(allow("ssm:GetParameter", "arn:aws:ssm:*:*:parameter/app/*")), target: param, read: "yes"},
	{name: "image", identity: s(allow("ecr:BatchGetImage", "*")), target: repo, read: "yes"},
	{name: "image push", identity: s(allow("ecr:PutImage", repo)), target: repo, read: "no", write: "yes"},
	{name: "IAM gives no way into a database server", identity: s(allow("*", "*")), target: rds, read: "no"},
}

func TestAccess(t *testing.T) {
	if len(accessCases) < 80 {
		t.Fatalf("only %d cases", len(accessCases))
	}
	for _, c := range accessCases {
		t.Run(c.name, func(t *testing.T) {
			who, target := c.who, c.target
			if who == "" {
				who = alice
			}
			if target == "" {
				target = bucket
			}
			id := identity(t, who, c.identity...)
			id.Boundary = docPtr(t, c.boundary)
			res := resource(t, target, c.policy)
			got := run([]Identity{id}, res)
			write := c.write
			if write == "" {
				write = "no"
			}
			// A bucket policy that lets everyone read says nothing about writing.
			if g := edge(got, id.Node, model.EdgeCanRead, res.Node); g != c.read {
				t.Errorf("read = %s, want %s: %+v", g, c.read, got.Edges)
			}
			if g := edge(got, id.Node, model.EdgeCanWrite, res.Node); g != write {
				t.Errorf("write = %s, want %s: %+v", g, write, got.Edges)
			}
		})
	}
}
