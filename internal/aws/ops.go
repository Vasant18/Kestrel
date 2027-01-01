package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Wire protocols.
const (
	protoQuery    = "query"
	protoEC2      = "ec2"
	protoJSON     = "json"
	protoRESTJSON = "rest-json"
	protoRESTXML  = "rest-xml"
	protoMetadata = "metadata" // the credential endpoints of a machine or container
)

type service struct {
	protocol string
	signing  string // name in the credential scope
	host     string // a pattern with {region}, {suffix} and {account}
	version  string // query and ec2
	target   string // json: the prefix of X-Amz-Target
	jsonType string // json: "1.0" or "1.1"
}

var services = map[string]service{
	"sts":                  {protocol: protoQuery, signing: "sts", host: "sts.{region}.{suffix}", version: "2011-06-15"},
	"ec2":                  {protocol: protoEC2, signing: "ec2", host: "ec2.{region}.{suffix}", version: "2016-11-15"},
	"elasticloadbalancing": {protocol: protoQuery, signing: "elasticloadbalancing", host: "elasticloadbalancing.{region}.{suffix}", version: "2015-12-01"},
	"iam":                  {protocol: protoQuery, signing: "iam", host: "{iam}", version: "2010-05-08"},
	"s3":                   {protocol: protoRESTXML, signing: "s3", host: "s3.{region}.{suffix}"},
	"s3control":            {protocol: protoRESTXML, signing: "s3", host: "{account}.s3-control.{region}.{suffix}"},
	"rds":                  {protocol: protoQuery, signing: "rds", host: "rds.{region}.{suffix}", version: "2014-10-31"},
	"lambda":               {protocol: protoRESTJSON, signing: "lambda", host: "lambda.{region}.{suffix}"},
	"eks":                  {protocol: protoRESTJSON, signing: "eks", host: "eks.{region}.{suffix}"},
	"ecs":                  {protocol: protoJSON, signing: "ecs", host: "ecs.{region}.{suffix}", target: "AmazonEC2ContainerServiceV20141113", jsonType: "1.1"},
	"ecr":                  {protocol: protoJSON, signing: "ecr", host: "api.ecr.{region}.{suffix}", target: "AmazonEC2ContainerRegistry_V20150921", jsonType: "1.1"},
	"secretsmanager":       {protocol: protoJSON, signing: "secretsmanager", host: "secretsmanager.{region}.{suffix}", target: "secretsmanager", jsonType: "1.1"},
	"kms":                  {protocol: protoJSON, signing: "kms", host: "kms.{region}.{suffix}", target: "TrentService", jsonType: "1.1"},
	"cloudtrail":           {protocol: protoJSON, signing: "cloudtrail", host: "cloudtrail.{region}.{suffix}", target: "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101", jsonType: "1.1"},
	"config":               {protocol: protoJSON, signing: "config", host: "config.{region}.{suffix}", target: "StarlingDoveService", jsonType: "1.1"},
	"guardduty":            {protocol: protoRESTJSON, signing: "guardduty", host: "guardduty.{region}.{suffix}"},
	"dynamodb":             {protocol: protoJSON, signing: "dynamodb", host: "dynamodb.{region}.{suffix}", target: "DynamoDB_20120810", jsonType: "1.0"},
	"sqs":                  {protocol: protoJSON, signing: "sqs", host: "sqs.{region}.{suffix}", target: "AmazonSQS", jsonType: "1.0"},
	"sns":                  {protocol: protoQuery, signing: "sns", host: "sns.{region}.{suffix}", version: "2010-03-31"},
	"sagemaker":            {protocol: protoJSON, signing: "sagemaker", host: "api.sagemaker.{region}.{suffix}", target: "SageMaker", jsonType: "1.1"},
	"bedrock":              {protocol: protoRESTJSON, signing: "bedrock", host: "bedrock.{region}.{suffix}"},
	"bedrock-agent":        {protocol: protoRESTJSON, signing: "bedrock", host: "bedrock-agent.{region}.{suffix}"},
	"imds":                 {protocol: protoMetadata},
	"container":            {protocol: protoMetadata},
}

// operation is one request Kestrel may send. Anything that is not in the table
// is refused before it is signed.
type operation struct {
	name     string // "service:Operation"
	method   string
	path     string   // rest: "{}" is one segment, "{+}" is all that is left
	sub      string   // S3: the subresource that names the operation
	params   []string // other query parameters a rest request may carry
	allow    string   // the permission it needs, "" when it needs none
	use      string
	optional string // the flag that needs it
}

func (o operation) service() service {
	name, _, _ := strings.Cut(o.name, ":")
	return services[name]
}

func (o operation) action() string {
	_, action, _ := strings.Cut(o.name, ":")
	return action
}

// call is a query, ec2 or json operation: a POST to "/" that names its action.
func call(name, allow, use string) operation {
	return operation{name: name, method: http.MethodPost, path: "/", allow: allow, use: use}
}

func get(name, path, allow, use string, params ...string) operation {
	return operation{name: name, method: http.MethodGet, path: path, allow: allow, use: use, params: params}
}

// bucket is a read of one subresource of a bucket.
func bucket(name, sub, allow, use string) operation {
	return operation{name: name, method: http.MethodGet, path: "/{}", sub: sub, allow: allow, use: use}
}

func needs(flag string, o operation) operation {
	o.optional = flag
	return o
}

var operations = table(
	call("sts:GetCallerIdentity", "", "find the account that is scanned"),
	call("sts:AssumeRoleWithWebIdentity", "", "sign in with a web identity token"),
	needs("--assume-role", call("sts:AssumeRole", "sts:AssumeRole", "take on the role to scan with")),
	operation{name: "imds:Token", method: http.MethodPut, path: "/latest/api/token", use: "open an instance metadata session"},
	get("imds:Get", "/latest/meta-data/{+}", "", "read the machine's role credentials and region"),
	get("container:Credentials", "", "", "read the container's role credentials"),

	call("ec2:DescribeRegions", "ec2:DescribeRegions", "find the enabled regions"),
	call("ec2:DescribeInstances", "ec2:DescribeInstances", "machines"),
	call("ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroups", "firewalls"),
	call("ec2:DescribeNetworkAcls", "ec2:DescribeNetworkAcls", "subnet firewalls"),
	call("ec2:DescribeSubnets", "ec2:DescribeSubnets", "subnets"),
	call("ec2:DescribeRouteTables", "ec2:DescribeRouteTables", "routes to the internet"),
	call("ec2:DescribeInternetGateways", "ec2:DescribeInternetGateways", "internet gateways"),
	call("ec2:DescribeVpcs", "ec2:DescribeVpcs", "networks"),
	call("ec2:DescribeFlowLogs", "ec2:DescribeFlowLogs", "network flow logs"),
	call("ec2:DescribeVolumes", "ec2:DescribeVolumes", "disks"),
	call("ec2:DescribeSnapshots", "ec2:DescribeSnapshots", "disk snapshots"),
	call("ec2:DescribeSnapshotAttribute", "ec2:DescribeSnapshotAttribute", "whether a snapshot is public"),
	call("ec2:DescribeImages", "ec2:DescribeImages", "machine images"),
	call("ec2:GetEbsEncryptionByDefault", "ec2:GetEbsEncryptionByDefault", "default disk encryption"),

	call("elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeLoadBalancers", "load balancers"),
	call("elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeListeners", "listening ports and TLS"),
	call("elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetGroups", "where traffic goes"),
	call("elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeTargetHealth", "registered targets"),

	call("iam:GetAccountAuthorizationDetails", "iam:GetAccountAuthorizationDetails", "users, groups, roles and policies"),
	call("iam:GetAccountSummary", "iam:GetAccountSummary", "root MFA and keys"),
	call("iam:GetAccountPasswordPolicy", "iam:GetAccountPasswordPolicy", "password policy"),
	call("iam:GenerateCredentialReport", "iam:GenerateCredentialReport", "ask for the credential report"),
	call("iam:GetCredentialReport", "iam:GetCredentialReport", "MFA, passwords and key ages"),
	call("iam:ListAccessKeys", "iam:ListAccessKeys", "access key ids"),
	call("iam:GetAccessKeyLastUsed", "iam:GetAccessKeyLastUsed", "when a key was used"),
	call("iam:ListOpenIDConnectProviders", "iam:ListOpenIDConnectProviders", "outside identity providers"),

	get("s3:ListBuckets", "/", "s3:ListAllMyBuckets", "buckets", "max-buckets", "continuation-token"),
	bucket("s3:GetBucketLocation", "location", "s3:GetBucketLocation", "the region of a bucket"),
	bucket("s3:GetPublicAccessBlock", "publicAccessBlock", "s3:GetBucketPublicAccessBlock", "public access block of a bucket"),
	bucket("s3:GetBucketPolicyStatus", "policyStatus", "s3:GetBucketPolicyStatus", "whether a bucket policy is public"),
	bucket("s3:GetBucketPolicy", "policy", "s3:GetBucketPolicy", "bucket policy"),
	bucket("s3:GetBucketAcl", "acl", "s3:GetBucketAcl", "bucket access list"),
	bucket("s3:GetBucketEncryption", "encryption", "s3:GetEncryptionConfiguration", "default encryption"),
	bucket("s3:GetBucketVersioning", "versioning", "s3:GetBucketVersioning", "versioning"),
	bucket("s3:GetBucketLogging", "logging", "s3:GetBucketLogging", "access logging"),
	needs("--sample-data", operation{name: "s3:ListObjectsV2", method: http.MethodGet, path: "/{}", sub: "list-type",
		params: []string{"prefix", "max-keys", "continuation-token", "encoding-type"},
		allow:  "s3:ListBucket", use: "list objects to sample"}),
	needs("--sample-data", get("s3:GetObject", "/{}/{+}", "s3:GetObject", "read the start of sampled objects")),
	get("s3control:GetPublicAccessBlock", "/v20180820/configuration/publicAccessBlock", "s3:GetAccountPublicAccessBlock", "public access block of the account"),

	call("rds:DescribeDBInstances", "rds:DescribeDBInstances", "database instances"),
	call("rds:DescribeDBClusters", "rds:DescribeDBClusters", "database clusters"),
	call("rds:DescribeDBSnapshots", "rds:DescribeDBSnapshots", "database snapshots"),
	call("rds:DescribeDBSnapshotAttributes", "rds:DescribeDBSnapshotAttributes", "whether a snapshot is public"),
	call("rds:DescribeDBClusterSnapshots", "rds:DescribeDBClusterSnapshots", "cluster snapshots"),
	call("rds:DescribeDBClusterSnapshotAttributes", "rds:DescribeDBClusterSnapshotAttributes", "whether a cluster snapshot is public"),

	call("dynamodb:ListTables", "dynamodb:ListTables", "tables"),
	call("dynamodb:DescribeTable", "dynamodb:DescribeTable", "encryption and protection of a table"),
	call("dynamodb:DescribeContinuousBackups", "dynamodb:DescribeContinuousBackups", "point-in-time recovery"),
	call("dynamodb:GetResourcePolicy", "dynamodb:GetResourcePolicy", "table policy"),

	get("lambda:ListFunctions", "/2015-03-31/functions", "lambda:ListFunctions", "functions, their roles and variables", "Marker", "MaxItems"),
	get("lambda:GetPolicy", "/2015-03-31/functions/{}/policy", "lambda:GetPolicy", "who may invoke a function or an alias of it", "Qualifier"),
	get("lambda:ListFunctionUrlConfigs", "/2021-10-31/functions/{}/urls", "lambda:ListFunctionUrlConfigs", "function addresses, with those of aliases", "Marker", "MaxItems"),
	get("lambda:ListAliases", "/2015-03-31/functions/{}/aliases", "lambda:ListAliases", "aliases, which have policies of their own", "Marker", "MaxItems"),

	call("ecs:ListClusters", "ecs:ListClusters", "container clusters"),
	call("ecs:ListServices", "ecs:ListServices", "services"),
	call("ecs:DescribeServices", "ecs:DescribeServices", "network settings of services"),
	call("ecs:DescribeTaskDefinition", "ecs:DescribeTaskDefinition", "images, roles and settings of tasks"),

	get("eks:ListClusters", "/clusters", "eks:ListClusters", "Kubernetes clusters", "nextToken", "maxResults"),
	get("eks:DescribeCluster", "/clusters/{}", "eks:DescribeCluster", "endpoint, logging and issuer"),
	get("eks:ListNodegroups", "/clusters/{}/node-groups", "eks:ListNodegroups", "node groups", "nextToken", "maxResults"),
	get("eks:DescribeNodegroup", "/clusters/{}/node-groups/{}", "eks:DescribeNodegroup", "roles of node groups"),
	get("eks:ListPodIdentityAssociations", "/clusters/{}/pod-identity-associations", "eks:ListPodIdentityAssociations", "service accounts with a role", "nextToken", "maxResults"),
	get("eks:DescribePodIdentityAssociation", "/clusters/{}/pod-identity-associations/{}", "eks:DescribePodIdentityAssociation", "the role of a service account"),

	call("ecr:DescribeRepositories", "ecr:DescribeRepositories", "image repositories"),
	call("ecr:GetRepositoryPolicy", "ecr:GetRepositoryPolicy", "repository policy"),
	call("ecr:GetRegistryScanningConfiguration", "ecr:GetRegistryScanningConfiguration", "which repositories the registry scans"),

	call("secretsmanager:ListSecrets", "secretsmanager:ListSecrets", "secret names and rotation, never a value"),
	call("secretsmanager:GetResourcePolicy", "secretsmanager:GetResourcePolicy", "who may read a secret"),

	call("kms:ListKeys", "kms:ListKeys", "keys"),
	call("kms:DescribeKey", "kms:DescribeKey", "who manages a key"),
	call("kms:GetKeyRotationStatus", "kms:GetKeyRotationStatus", "key rotation"),
	call("kms:GetKeyPolicy", "kms:GetKeyPolicy", "who may use a key"),

	call("sqs:ListQueues", "sqs:ListQueues", "queues"),
	call("sqs:GetQueueAttributes", "sqs:GetQueueAttributes", "queue policy and encryption"),
	call("sns:ListTopics", "sns:ListTopics", "topics"),
	call("sns:GetTopicAttributes", "sns:GetTopicAttributes", "topic policy and encryption"),

	call("cloudtrail:DescribeTrails", "cloudtrail:DescribeTrails", "audit trails"),
	call("cloudtrail:GetTrailStatus", "cloudtrail:GetTrailStatus", "whether a trail is recording"),
	call("cloudtrail:GetEventSelectors", "cloudtrail:GetEventSelectors", "what a trail records"),
	call("cloudtrail:LookupEvents", "cloudtrail:LookupEvents", "recent changes, for watching"),
	get("guardduty:ListDetectors", "/detector", "guardduty:ListDetectors", "threat detection", "nextToken", "maxResults"),
	get("guardduty:GetDetector", "/detector/{}", "guardduty:GetDetector", "whether detection is on"),
	call("config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorderStatus", "configuration recording"),

	call("sagemaker:ListNotebookInstances", "sagemaker:ListNotebookInstances", "notebooks"),
	call("sagemaker:DescribeNotebookInstance", "sagemaker:DescribeNotebookInstance", "settings of a notebook"),
	call("sagemaker:ListEndpoints", "sagemaker:ListEndpoints", "model endpoints"),
	get("bedrock:GetModelInvocationLoggingConfiguration", "/logging/modelinvocations", "bedrock:GetModelInvocationLoggingConfiguration", "logging of model calls"),
	get("bedrock:ListCustomModels", "/custom-models", "bedrock:ListCustomModels", "custom models", "nextToken", "maxResults"),
	// ListAgents is a read that AWS serves as a POST.
	operation{name: "bedrock-agent:ListAgents", method: http.MethodPost, path: "/agents/", allow: "bedrock:ListAgents", use: "agents"},
	get("bedrock-agent:GetAgent", "/agents/{}/", "bedrock:GetAgent", "the role and guardrail of an agent"),
)

func table(list ...operation) map[string]operation {
	out := make(map[string]operation, len(list))
	for _, o := range list {
		out[o.name] = o
	}
	return out
}

// Permission is one operation Kestrel sends and what it needs.
type Permission struct {
	Operation  string
	Permission string
	For        string
	Optional   string // the flag that needs it
}

// Permissions lists what a scan and a watch ask for. It is made from the table
// that the gate checks.
func Permissions() []Permission {
	var out []Permission
	for _, o := range operations {
		if o.allow != "" {
			out = append(out, Permission{Operation: o.name, Permission: o.allow, For: o.use, Optional: o.optional})
		}
	}
	// Reading an object encrypted with a KMS key also uses that key.
	out = append(out, Permission{Operation: "s3:GetObject", Permission: "kms:Decrypt",
		For: "read sampled objects that are encrypted with a KMS key", Optional: "--sample-data"})
	slices.SortStableFunc(out, func(a, b Permission) int { return strings.Compare(a.Operation, b.Operation) })
	return out
}

// Role is the smallest read-only IAM policy for a scan without optional flags.
func Role() string {
	var actions []string
	for _, p := range Permissions() {
		if p.Optional == "" {
			actions = append(actions, p.Permission)
		}
	}
	slices.Sort(actions)
	type statement struct {
		Sid      string
		Effect   string
		Action   []string
		Resource string
	}
	policy := struct {
		Version   string
		Statement []statement
	}{"2012-10-17", []statement{{"KestrelRead", "Allow", slices.Compact(actions), "*"}}}
	out, _ := json.MarshalIndent(policy, "", "  ")
	return string(out) + "\n"
}

var (
	regionName  = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}$`)
	accountID   = regexp.MustCompile(`^\d{12}$`)
	iamHosts    = []string{"iam.amazonaws.com", "iam.cn-north-1.amazonaws.com.cn", "iam.us-gov.amazonaws.com"}
	imdsHosts   = []string{"169.254.169.254"}
	dnsSuffixes = []string{"amazonaws.com", "amazonaws.com.cn"}
)

// hostOf tells whether a host is one the service is reached at.
func hostOf(svc service, host string) bool {
	if svc.host == "{iam}" {
		return slices.Contains(iamHosts, host)
	}
	for _, suffix := range dnsSuffixes {
		rest, ok := strings.CutSuffix(host, "."+suffix)
		if !ok {
			continue
		}
		pattern := strings.Split(strings.TrimSuffix(svc.host, ".{suffix}"), ".")
		labels := strings.Split(rest, ".")
		if len(labels) != len(pattern) {
			return false
		}
		for i, want := range pattern {
			switch want {
			case "{region}":
				ok = regionName.MatchString(labels[i])
			case "{account}":
				ok = accountID.MatchString(labels[i])
			default:
				ok = labels[i] == want
			}
			if !ok {
				return false
			}
		}
		return true
	}
	return false
}

// pathMatches compares an escaped path with the template of an operation.
func pathMatches(template, path string) bool {
	want := strings.Split(template, "/")
	got := strings.Split(path, "/")
	for i, w := range want {
		if i >= len(got) {
			return false
		}
		switch w {
		case "{+}":
			return strings.Join(got[i:], "/") != ""
		case "{}":
			if got[i] == "" || got[i] == "." || got[i] == ".." {
				return false
			}
		default:
			if got[i] != w {
				return false
			}
		}
	}
	return len(got) == len(want)
}

// gate is the list of what may be sent. It looks at the request itself, so that
// a wrong name given by a caller does not let another request through.
type gate struct {
	endpoint  *url.URL // every request goes here when set
	container *url.URL // the container credential address, from the environment
}

func (g *gate) check(name string, r *http.Request) error {
	o, ok := operations[name]
	if !ok {
		return errors.New("the operation is not on the list of reads")
	}
	if r.Method != o.method {
		return fmt.Errorf("%s is not the method of this operation", r.Method)
	}
	host := r.URL.Host
	if g.endpoint != nil {
		if r.URL.Host != g.endpoint.Host || r.URL.Scheme != g.endpoint.Scheme {
			return errors.New("the address is not the test endpoint")
		}
		host = r.Host
	} else if r.Host != "" && r.Host != r.URL.Host {
		return errors.New("the Host header names another host")
	}
	svc := o.service()
	switch name {
	case "container:Credentials":
		want := g.container
		if want == nil || host != want.Host || r.URL.EscapedPath() != want.EscapedPath() || r.URL.RawQuery != want.RawQuery ||
			g.endpoint == nil && r.URL.Scheme != want.Scheme {
			return errors.New("the address is not the container credential endpoint")
		}
		return nil
	case "imds:Token", "imds:Get":
		if !slices.Contains(imdsHosts, host) {
			return errors.New("the address is not the instance metadata service")
		}
		if r.URL.RawQuery != "" || !pathMatches(o.path, r.URL.EscapedPath()) || strings.Contains(r.URL.Path, "..") {
			return errors.New("the path is not the one of this operation")
		}
		return nil
	}
	if !hostOf(svc, host) {
		return fmt.Errorf("%.100q is not a host of the service", host)
	}
	if g.endpoint == nil && r.URL.Scheme != "https" {
		return errors.New("the address is not https")
	}
	switch svc.protocol {
	case protoQuery, protoEC2:
		return checkForm(o, svc, r)
	case protoJSON:
		if r.URL.EscapedPath() != "/" || r.URL.RawQuery != "" {
			return errors.New("the path is not the one of this operation")
		}
		if got := r.Header.Values("X-Amz-Target"); len(got) != 1 || got[0] != svc.target+"."+o.action() {
			return errors.New("the target header names another operation")
		}
		return nil
	}
	if !pathMatches(o.path, r.URL.EscapedPath()) {
		return errors.New("the path is not the one of this operation")
	}
	if r.Header.Get("X-Amz-Target") != "" || r.Header.Get("X-Amz-Copy-Source") != "" {
		return errors.New("a header changes what the request does")
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errors.New("the query can not be read")
	}
	if o.sub != "" && !query.Has(o.sub) {
		return errors.New("the query does not name this operation")
	}
	for key := range query {
		if key != o.sub && !slices.Contains(o.params, key) {
			return fmt.Errorf("the query parameter %.40q is not one of this operation", key)
		}
	}
	return nil
}

// checkForm reads the action out of the body of a query or ec2 request.
func checkForm(o operation, svc service, r *http.Request) error {
	if r.URL.EscapedPath() != "/" || r.URL.RawQuery != "" || r.Header.Get("X-Amz-Target") != "" {
		return errors.New("the path is not the one of this operation")
	}
	if r.GetBody == nil {
		return errors.New("the request has no body that can be checked")
	}
	rc, err := r.GetBody()
	if err != nil {
		return err
	}
	defer rc.Close()
	body, err := io.ReadAll(io.LimitReader(rc, maxSignBody))
	if err != nil {
		return err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return errors.New("the form can not be read")
	}
	if a, v := form["Action"], form["Version"]; len(a) != 1 || a[0] != o.action() || len(v) != 1 || v[0] != svc.version {
		return errors.New("the form names another operation")
	}
	return nil
}
