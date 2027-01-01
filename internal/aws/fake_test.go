package aws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const testAccount = "111122223333"

// received is what the fake account was asked.
type received struct {
	service, region, op, arg string
	method, path             string
	form, query              url.Values
	body                     map[string]any
	header                   http.Header
}

type reply struct {
	status int
	body   string
	header map[string]string
}

func ok(body string) reply { return reply{status: 200, body: body} }

// denied answers in the form of the protocol the call uses.
func failure(status int, code string) reply {
	return reply{status: status, body: "", header: map[string]string{"test-code": code}}
}

// fake is an account that answers in the documented forms of each protocol. An
// operation that was not given an answer gets an empty one.
type fake struct {
	t       *testing.T
	answers map[string]reply
	// next, when set, may answer a call itself.
	next func(received) (reply, bool)

	mu    sync.Mutex
	calls []received
}

var restRoutes = []struct {
	service, method, op string
	path                *regexp.Regexp
}{
	{"lambda", "GET", "ListFunctions", regexp.MustCompile(`^/2015-03-31/functions$`)},
	{"lambda", "GET", "GetPolicy", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/policy$`)},
	{"lambda", "GET", "ListFunctionUrlConfigs", regexp.MustCompile(`^/2021-10-31/functions/([^/]+)/urls$`)},
	{"lambda", "GET", "ListAliases", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/aliases$`)},
	{"eks", "GET", "ListClusters", regexp.MustCompile(`^/clusters$`)},
	{"eks", "GET", "DescribeCluster", regexp.MustCompile(`^/clusters/([^/]+)$`)},
	{"eks", "GET", "ListNodegroups", regexp.MustCompile(`^/clusters/([^/]+)/node-groups$`)},
	{"eks", "GET", "DescribeNodegroup", regexp.MustCompile(`^/clusters/[^/]+/node-groups/([^/]+)$`)},
	{"eks", "GET", "ListPodIdentityAssociations", regexp.MustCompile(`^/clusters/([^/]+)/pod-identity-associations$`)},
	{"eks", "GET", "DescribePodIdentityAssociation", regexp.MustCompile(`^/clusters/[^/]+/pod-identity-associations/([^/]+)$`)},
	{"guardduty", "GET", "ListDetectors", regexp.MustCompile(`^/detector$`)},
	{"guardduty", "GET", "GetDetector", regexp.MustCompile(`^/detector/([^/]+)$`)},
	{"bedrock", "GET", "GetModelInvocationLoggingConfiguration", regexp.MustCompile(`^/logging/modelinvocations$`)},
	{"bedrock", "GET", "ListCustomModels", regexp.MustCompile(`^/custom-models$`)},
	{"bedrock-agent", "POST", "ListAgents", regexp.MustCompile(`^/agents/$`)},
	{"bedrock-agent", "GET", "GetAgent", regexp.MustCompile(`^/agents/([^/]+)/$`)},
	{"s3control", "GET", "GetPublicAccessBlock", regexp.MustCompile(`^/v20180820/configuration/publicAccessBlock$`)},
}

var s3Subresources = map[string]string{
	"location": "GetBucketLocation", "publicAccessBlock": "GetPublicAccessBlock", "policyStatus": "GetBucketPolicyStatus",
	"policy": "GetBucketPolicy", "acl": "GetBucketAcl", "encryption": "GetBucketEncryption", "versioning": "GetBucketVersioning",
	"logging": "GetBucketLogging", "list-type": "ListObjectsV2",
}

func (f *fake) understand(r *http.Request) received {
	data, _ := io.ReadAll(r.Body)
	c := received{method: r.Method, path: r.URL.EscapedPath(), query: r.URL.Query(), header: r.Header.Clone()}
	labels := strings.Split(r.Host, ".")
	switch {
	case r.Host == "169.254.169.254":
		c.service, c.op = "imds", r.URL.Path
		return c
	case r.Host == "169.254.170.2" || r.Host == "credentials.example.com":
		c.service, c.op = "container", "Credentials"
		return c
	case labels[0] == "api":
		c.service, c.region = labels[1], labels[2]
	case len(labels) > 1 && labels[1] == "s3-control":
		c.service, c.region = "s3control", labels[2]
	case labels[0] == "iam":
		c.service = "iam"
	default:
		c.service, c.region = labels[0], labels[1]
	}
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		c.op = target[strings.LastIndexByte(target, '.')+1:]
		json.Unmarshal(data, &c.body)
		for _, k := range []string{"TableName", "KeyId", "SecretId", "QueueUrl", "Name", "TrailName", "NotebookInstanceName", "repositoryName", "cluster", "taskDefinition", "ResourceArn"} {
			if v, ok := c.body[k].(string); ok {
				c.arg = v
				break
			}
		}
		return c
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		c.form, _ = url.ParseQuery(string(data))
		c.op = c.form.Get("Action")
		for _, k := range []string{"UserName", "SnapshotId", "LoadBalancerArn", "TargetGroupArn", "TopicArn", "DBSnapshotIdentifier", "DBClusterSnapshotIdentifier", "AccessKeyId"} {
			if v := c.form.Get(k); v != "" {
				c.arg = v
				break
			}
		}
		return c
	}
	json.Unmarshal(data, &c.body)
	if c.service == "s3" {
		bucket, key, hasKey := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		switch {
		case bucket == "":
			c.op = "ListBuckets"
		case hasKey:
			c.op, c.arg = "GetObject", bucket+"/"+key
		default:
			c.arg = bucket
			for sub, op := range s3Subresources {
				if c.query.Has(sub) {
					c.op = op
				}
			}
		}
		return c
	}
	for _, route := range restRoutes {
		if m := route.path.FindStringSubmatch(c.path); m != nil && route.service == c.service && route.method == c.method {
			c.op = route.op
			if len(m) > 1 {
				c.arg = m[1]
			}
			if q := c.query.Get("Qualifier"); q != "" {
				c.arg += ":" + q
			}
		}
	}
	return c
}

// defaults are the answers of an account that holds nothing.
func defaults(c received) reply {
	report := base64.StdEncoding.EncodeToString([]byte("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,mfa_active,access_key_1_active,access_key_2_active\n" +
		"<root_account>,arn:aws:iam::111122223333:root,2020-01-01T00:00:00+00:00,not_supported,N/A,not_supported,true,false,false\n"))
	switch c.service + ":" + c.op {
	case "sts:GetCallerIdentity":
		return ok(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::111122223333:user/auditor</Arn><Account>111122223333</Account><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case "ec2:DescribeRegions":
		return ok(`<DescribeRegionsResponse><regionInfo><item><regionName>us-east-1</regionName><optInStatus>opt-in-not-required</optInStatus></item><item><regionName>eu-west-1</regionName><optInStatus>opt-in-not-required</optInStatus></item><item><regionName>ap-east-1</regionName><optInStatus>not-opted-in</optInStatus></item></regionInfo></DescribeRegionsResponse>`)
	case "ec2:GetEbsEncryptionByDefault":
		return ok(`<GetEbsEncryptionByDefaultResponse><ebsEncryptionByDefault>true</ebsEncryptionByDefault></GetEbsEncryptionByDefaultResponse>`)
	case "iam:GetAccountSummary":
		return ok(`<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>1</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`)
	case "iam:GetAccountPasswordPolicy":
		return failure(404, "NoSuchEntity")
	case "iam:GenerateCredentialReport":
		return ok(`<GenerateCredentialReportResponse><GenerateCredentialReportResult><State>COMPLETE</State></GenerateCredentialReportResult></GenerateCredentialReportResponse>`)
	case "iam:GetCredentialReport":
		return ok(`<GetCredentialReportResponse><GetCredentialReportResult><Content>` + report + `</Content></GetCredentialReportResult></GetCredentialReportResponse>`)
	case "s3control:GetPublicAccessBlock":
		return failure(404, "NoSuchPublicAccessBlockConfiguration")
	case "ecr:GetRegistryScanningConfiguration":
		return ok(`{"scanningConfiguration":{"scanType":"BASIC","rules":[]}}`)
	case "s3:ListBuckets":
		return ok(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`)
	case "s3:ListObjectsV2":
		return ok(`<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`)
	case "s3:GetBucketLocation":
		return ok(`<LocationConstraint/>`)
	case "s3:GetPublicAccessBlock":
		return failure(404, "NoSuchPublicAccessBlockConfiguration")
	case "s3:GetBucketPolicyStatus", "s3:GetBucketPolicy":
		return failure(404, "NoSuchBucketPolicy")
	case "s3:GetBucketAcl":
		return ok(`<AccessControlPolicy><Owner><ID>abc</ID></Owner><AccessControlList><Grant><Grantee><ID>abc</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`)
	case "s3:GetBucketEncryption":
		return ok(`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`)
	case "s3:GetBucketVersioning":
		return ok(`<VersioningConfiguration/>`)
	case "s3:GetBucketLogging":
		return ok(`<BucketLoggingStatus/>`)
	}
	switch c.service {
	case "ec2", "iam", "rds", "sns", "elasticloadbalancing", "sts":
		return ok(`<` + c.op + `Response/>`)
	}
	return ok(`{}`)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := f.understand(r)
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	if c.op == "" {
		f.t.Errorf("a request the service does not have: %s %s %s", r.Method, r.Host, r.URL)
	}
	name := c.service + ":" + c.op
	var a reply
	found := false
	for _, key := range []string{name + "/" + c.arg + "@" + c.region, name + "/" + c.arg, name + "@" + c.region, name} {
		if a, found = f.answers[key]; found {
			break
		}
	}
	if !found {
		a = defaults(c)
	}
	if f.next != nil {
		f.mu.Lock()
		if special, ok := f.next(c); ok {
			a = special
		}
		f.mu.Unlock()
	}
	if code := a.header["test-code"]; code != "" {
		switch {
		case c.service == "s3" || c.service == "s3control":
			a.body = `<Error><Code>` + code + `</Code><Message>no</Message></Error>`
		case c.service == "ec2":
			a.body = `<Response><Errors><Error><Code>` + code + `</Code><Message>no</Message></Error></Errors></Response>`
		case c.form != nil:
			a.body = `<ErrorResponse><Error><Code>` + code + `</Code><Message>no</Message></Error></ErrorResponse>`
		default:
			a.body = `{"__type":"com.amazonaws.service#` + code + `","message":"no"}`
		}
	} else {
		for k, v := range a.header {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(a.status)
	io.WriteString(w, a.body)
}

func (f *fake) asked(name string) []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []received
	for _, c := range f.calls {
		if c.service+":"+c.op == name {
			out = append(out, c)
		}
	}
	return out
}

var testEnv = map[string]string{
	"AWS_ACCESS_KEY_ID":     "AKIAIOSFODNN7EXAMPLE",
	"AWS_SECRET_ACCESS_KEY": "not-a-" + "real-secret",
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func noCommand(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("no command is run here")
}

func newFake(t *testing.T, answers map[string]reply) (*fake, string) {
	t.Helper()
	f := &fake{t: t, answers: answers}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	return f, server.URL
}

func testOptions(t *testing.T, endpoint string, env map[string]string) Options {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KUBECONFIG", "")
	return Options{Endpoint: endpoint, Home: t.TempDir(), Run: noCommand,
		Getenv: func(k string) string { return env[k] }}
}

// scanFake scans an account that gives the answers.
func scanFake(t *testing.T, answers map[string]reply, change ...func(*Options)) (*fake, *model.Scan) {
	t.Helper()
	f, endpoint := newFake(t, answers)
	o := testOptions(t, endpoint, testEnv)
	for _, c := range change {
		c(&o)
	}
	collector, err := New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	collector.now = func() time.Time { return testNow }
	collector.sleep = func(context.Context, time.Duration) error { return nil }
	scan, err := collector.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// A scan is stored and sent as JSON, so it has to hold after that too.
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	var again model.Scan
	if err := json.Unmarshal(data, &again); err != nil {
		t.Fatal(err)
	}
	for _, n := range again.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("node %s: %v", n.ID, err)
		}
		if !model.KnownNodeType(n.Type) {
			t.Errorf("node %s has type %s", n.ID, n.Type)
		}
	}
	for _, e := range again.Edges {
		if err := model.CheckProperties(e.Properties); err != nil {
			t.Errorf("edge %s -> %s: %v", e.From, e.To, err)
		}
	}
	return f, scan
}

func find(t *testing.T, scan *model.Scan, id string) model.Node {
	t.Helper()
	for _, n := range scan.Nodes {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("no node %s among\n%s", id, strings.Join(ids(scan), "\n"))
	return model.Node{}
}

func ids(scan *model.Scan) []string {
	var out []string
	for _, n := range scan.Nodes {
		out = append(out, n.ID)
	}
	slices.Sort(out)
	return out
}

func edges(scan *model.Scan, from string, t model.EdgeType) []string {
	var out []string
	for _, e := range scan.Edges {
		if e.From == from && e.Type == t {
			out = append(out, e.To)
		}
	}
	slices.Sort(out)
	return out
}

// expect compares some properties of a node. A nil value means the property must
// be absent, which is unknown.
func expect(t *testing.T, scan *model.Scan, id string, want map[string]any) {
	t.Helper()
	n := find(t, scan, id)
	for name, value := range want {
		got, known := n.Properties[name]
		if value == nil {
			if known {
				t.Errorf("%s: %s = %v, want unknown", id, name, got)
			}
			continue
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(value)
		if !known || string(a) != string(b) {
			t.Errorf("%s: %s = %s, want %s", id, name, a, b)
		}
	}
}

const (
	accountNode = "account:aws:111122223333"
	machineNode = "machine:aws:arn:aws:ec2:us-east-1:111122223333:instance/i-0aaaaaaaaaaaaaaa1"
	roleNode    = "identity:aws:arn:aws:iam::111122223333:role/web"
	privateNode = "bucket:aws:arn:aws:s3:::example-private"
	publicNode  = "bucket:aws:arn:aws:s3:::example-public"
)
