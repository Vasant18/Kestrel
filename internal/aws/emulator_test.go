package aws_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/aws"
	"github.com/Vasant18/Kestrel/internal/model"
)

// This test runs the collector against an emulator such as moto, after putting a
// small account into it. It is skipped unless KESTREL_AWS_ENDPOINT names one.
// It writes to the emulator, so it takes an address on this machine only.

type seeder struct {
	t        *testing.T
	endpoint *url.URL
	refused  []string
}

const seedRegion = "us-east-1"

// send signs one request as AWS would expect it and returns the answer.
func (s *seeder) send(service, host, method, path string, header map[string]string, body string) string {
	s.t.Helper()
	r, err := http.NewRequest(method, s.endpoint.String()+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	r.Host = host
	for k, v := range header {
		r.Header.Set(k, v)
	}
	if err := aws.SignForTest(r, "AKIAIOSFODNN7EXAMPLE", "emulator", seedRegion, service); err != nil {
		s.t.Fatal(err)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	res, err := client.Do(r)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		line := host + " " + method + " " + path + " " + actionOf(header, body) + ": " + res.Status + " " + short(string(data))
		s.refused = append(s.refused, line)
		return ""
	}
	return string(data)
}

func short(s string) string { return model.Short(s, 200) }

func actionOf(header map[string]string, body string) string {
	if t := header["X-Amz-Target"]; t != "" {
		return t
	}
	form, _ := url.ParseQuery(body)
	return form.Get("Action")
}

func (s *seeder) query(service, host, version, action string, params ...string) string {
	s.t.Helper()
	form := url.Values{"Action": {action}, "Version": {version}}
	for i := 0; i+1 < len(params); i += 2 {
		form.Set(params[i], params[i+1])
	}
	return s.send(service, host, "POST", "/", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, form.Encode())
}

func (s *seeder) ec2(action string, params ...string) string {
	return s.query("ec2", "ec2.us-east-1.amazonaws.com", "2016-11-15", action, params...)
}

func (s *seeder) iam(action string, params ...string) string {
	return s.query("iam", "iam.amazonaws.com", "2010-05-08", action, params...)
}

func (s *seeder) json(service, target, version string, body any) string {
	data, _ := json.Marshal(body)
	return s.send(service, service+".us-east-1.amazonaws.com", "POST", "/",
		map[string]string{"Content-Type": "application/x-amz-json-" + version, "X-Amz-Target": target}, string(data))
}

func (s *seeder) s3(method, path string, header map[string]string, body string) string {
	return s.send("s3", "s3.us-east-1.amazonaws.com", method, path, header, body)
}

func between(text, tag string) string {
	m := regexp.MustCompile(`<` + tag + `>([^<]*)</` + tag + `>`).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1]
}

// seeded names what was made.
type seeded struct{ instance, role, private, public string }

func (s *seeder) seed() seeded {
	t := s.t
	out := seeded{private: "kestrel-lab-private", public: "kestrel-lab-public", role: "kestrel-lab-web"}

	// Two buckets: one public by its access list, one private with data.
	s.s3("PUT", "/"+out.private, nil, "")
	s.s3("PUT", "/"+out.public, nil, "")
	s.s3("DELETE", "/"+out.public+"?publicAccessBlock=", nil, "")
	s.s3("PUT", "/"+out.public+"?acl=", map[string]string{"X-Amz-Acl": "public-read"}, "")
	rows := "name,card\na,4111111111111111\nb,4012888888881881\nc,5555555555554444\nd,378282246310005\ne,6011111111111117\n"
	s.s3("PUT", "/"+out.private+"/exports/cards.csv", map[string]string{"Content-Type": "text/csv"}, rows)

	// A role that reads the private bucket.
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::kestrel-lab-private","arn:aws:s3:::kestrel-lab-private/*"]}]}`
	s.iam("CreateRole", "RoleName", out.role, "AssumeRolePolicyDocument", trust)
	s.iam("PutRolePolicy", "RoleName", out.role, "PolicyName", "read", "PolicyDocument", policy)
	s.iam("CreateInstanceProfile", "InstanceProfileName", out.role)
	s.iam("AddRoleToInstanceProfile", "InstanceProfileName", out.role, "RoleName", out.role)
	s.iam("CreateUser", "UserName", "kestrel-lab-user")
	s.iam("CreateLoginProfile", "UserName", "kestrel-lab-user", "Password", "Emulator-only-"+"Passw0rd!")
	s.iam("CreateAccessKey", "UserName", "kestrel-lab-user")

	// A network with a way out, and an instance in it with SSH open.
	vpc := between(s.ec2("CreateVpc", "CidrBlock", "10.42.0.0/16"), "vpcId")
	subnet := between(s.ec2("CreateSubnet", "VpcId", vpc, "CidrBlock", "10.42.1.0/24"), "subnetId")
	gateway := between(s.ec2("CreateInternetGateway"), "internetGatewayId")
	s.ec2("AttachInternetGateway", "InternetGatewayId", gateway, "VpcId", vpc)
	table := between(s.ec2("CreateRouteTable", "VpcId", vpc), "routeTableId")
	s.ec2("CreateRoute", "RouteTableId", table, "DestinationCidrBlock", "0.0.0.0/0", "GatewayId", gateway)
	s.ec2("AssociateRouteTable", "RouteTableId", table, "SubnetId", subnet)
	group := between(s.ec2("CreateSecurityGroup", "GroupName", "kestrel-lab-web", "GroupDescription", "lab", "VpcId", vpc), "groupId")
	s.ec2("AuthorizeSecurityGroupIngress", "GroupId", group, "IpPermissions.1.IpProtocol", "tcp", "IpPermissions.1.FromPort", "22",
		"IpPermissions.1.ToPort", "22", "IpPermissions.1.IpRanges.1.CidrIp", "0.0.0.0/0")
	image := between(s.ec2("DescribeImages"), "imageId")
	out.instance = between(s.ec2("RunInstances", "ImageId", image, "MinCount", "1", "MaxCount", "1", "IamInstanceProfile.Name", out.role,
		"NetworkInterface.1.DeviceIndex", "0", "NetworkInterface.1.SubnetId", subnet, "NetworkInterface.1.SecurityGroupId.1", group,
		"NetworkInterface.1.AssociatePublicIpAddress", "true"), "instanceId")
	if out.instance == "" {
		t.Fatalf("the instance could not be made: %v", s.refused)
	}
	volume := between(s.ec2("DescribeVolumes"), "volumeId")
	s.ec2("CreateSnapshot", "VolumeId", volume)

	// A little of the other services.
	s.query("rds", "rds.us-east-1.amazonaws.com", "2014-10-31", "CreateDBInstance", "DBInstanceIdentifier", "kestrel-lab-db",
		"DBInstanceClass", "db.t3.micro", "Engine", "postgres", "MasterUsername", "lab", "MasterUserPassword", "emulator-"+"only-pass", "AllocatedStorage", "20", "PubliclyAccessible", "true")
	s.json("dynamodb", "DynamoDB_20120810.CreateTable", "1.0", map[string]any{"TableName": "kestrel-lab", "BillingMode": "PAY_PER_REQUEST",
		"AttributeDefinitions": []any{map[string]any{"AttributeName": "id", "AttributeType": "S"}},
		"KeySchema":            []any{map[string]any{"AttributeName": "id", "KeyType": "HASH"}}})
	s.json("sqs", "AmazonSQS.CreateQueue", "1.0", map[string]any{"QueueName": "kestrel-lab"})
	s.query("sns", "sns.us-east-1.amazonaws.com", "2010-03-31", "CreateTopic", "Name", "kestrel-lab")
	s.json("secretsmanager", "secretsmanager.CreateSecret", "1.1", map[string]any{"Name": "kestrel-lab", "SecretString": "emulator-" + "value"})
	s.json("kms", "TrentService.CreateKey", "1.1", map[string]any{})
	s.send("ecr", "api.ecr.us-east-1.amazonaws.com", "POST", "/", map[string]string{"Content-Type": "application/x-amz-json-1.1",
		"X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.CreateRepository"}, `{"repositoryName":"kestrel-lab"}`)
	ecs := "AmazonEC2ContainerServiceV20141113."
	s.json("ecs", ecs+"CreateCluster", "1.1", map[string]any{"clusterName": "kestrel-lab"})
	s.json("ecs", ecs+"RegisterTaskDefinition", "1.1", map[string]any{"family": "kestrel-lab", "taskRoleArn": "arn:aws:iam::123456789012:role/" + out.role,
		"containerDefinitions": []any{map[string]any{"name": "app", "image": "example.com/app:1", "memory": 128, "privileged": true,
			"environment": []any{map[string]any{"name": "DB_PASSWORD", "value": "emulator-" + "pass-word-42"}}}}})
	s.json("ecs", ecs+"CreateService", "1.1", map[string]any{"cluster": "kestrel-lab", "serviceName": "app", "taskDefinition": "kestrel-lab", "desiredCount": 1})
	s.send("eks", "eks.us-east-1.amazonaws.com", "POST", "/clusters", map[string]string{"Content-Type": "application/json"},
		`{"name":"kestrel-lab","roleArn":"arn:aws:iam::123456789012:role/`+out.role+`","resourcesVpcConfig":{"subnetIds":["`+subnet+`"]}}`)
	s.send("guardduty", "guardduty.us-east-1.amazonaws.com", "POST", "/detector", map[string]string{"Content-Type": "application/json"}, `{"enable":true}`)
	trail := "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
	s.json("cloudtrail", trail+"CreateTrail", "1.1", map[string]any{"Name": "kestrel-lab", "S3BucketName": out.private, "IsMultiRegionTrail": true})
	s.json("cloudtrail", trail+"PutEventSelectors", "1.1", map[string]any{"TrailName": "kestrel-lab",
		"EventSelectors": []any{map[string]any{"ReadWriteType": "All", "IncludeManagementEvents": true}}})
	s.json("cloudtrail", trail+"StartLogging", "1.1", map[string]any{"Name": "kestrel-lab"})
	elb := func(action string, params ...string) string {
		return s.query("elasticloadbalancing", "elasticloadbalancing.us-east-1.amazonaws.com", "2015-12-01", action, params...)
	}
	second := between(s.ec2("CreateSubnet", "VpcId", vpc, "CidrBlock", "10.42.2.0/24", "AvailabilityZone", "us-east-1b"), "subnetId")
	s.ec2("AssociateRouteTable", "RouteTableId", table, "SubnetId", second)
	balancer := between(elb("CreateLoadBalancer", "Name", "kestrel-lab", "Subnets.member.1", subnet, "Subnets.member.2", second, "SecurityGroups.member.1", group, "Scheme", "internet-facing"), "LoadBalancerArn")
	targets := between(elb("CreateTargetGroup", "Name", "kestrel-lab", "Protocol", "HTTP", "Port", "22", "VpcId", vpc, "TargetType", "instance"), "TargetGroupArn")
	elb("RegisterTargets", "TargetGroupArn", targets, "Targets.member.1.Id", out.instance)
	elb("CreateListener", "LoadBalancerArn", balancer, "Protocol", "HTTP", "Port", "22",
		"DefaultActions.member.1.Type", "forward", "DefaultActions.member.1.TargetGroupArn", targets)
	s.rest("lambda", "lambda.us-east-1.amazonaws.com", "/2015-03-31/functions", map[string]any{"FunctionName": "kestrel-lab", "Runtime": "python3.12",
		"Role": "arn:aws:iam::123456789012:role/" + out.role, "Handler": "index.handler", "Code": map[string]any{"ZipFile": archive(t)},
		"Environment": map[string]any{"Variables": map[string]string{"API_TOKEN": "emulator-" + "pass-word-42"}}})
	s.rest("lambda", "lambda.us-east-1.amazonaws.com", "/2021-10-31/functions/kestrel-lab/url", map[string]any{"AuthType": "NONE"})
	s.rest("lambda", "lambda.us-east-1.amazonaws.com", "/2015-03-31/functions/kestrel-lab/policy",
		map[string]any{"StatementId": "url", "Action": "lambda:InvokeFunctionUrl", "Principal": "*", "FunctionUrlAuthType": "NONE"})
	s.json("sagemaker", "SageMaker.CreateNotebookInstance", "1.1", map[string]any{"NotebookInstanceName": "kestrel-lab",
		"InstanceType": "ml.t3.medium", "RoleArn": "arn:aws:iam::123456789012:role/" + out.role})
	s.json("config", "StarlingDoveService.PutConfigurationRecorder", "1.1", map[string]any{"ConfigurationRecorder": map[string]any{
		"name": "default", "roleARN": "arn:aws:iam::123456789012:role/" + out.role}})
	s.iam("UpdateAccountPasswordPolicy", "MinimumPasswordLength", "14", "PasswordReusePrevention", "24")
	s.rest("bedrock-agent", "bedrock-agent.us-east-1.amazonaws.com", "/agents/", map[string]any{"agentName": "kestrel-lab",
		"agentResourceRoleArn": "arn:aws:iam::123456789012:role/" + out.role, "foundationModel": "amazon.titan-text-express-v1", "instruction": strings.Repeat("Answer. ", 10)})
	return out
}

// rest sends a JSON request with PUT or POST, whichever the service takes.
func (s *seeder) rest(service, host, path string, body any) {
	signing, method := service, "POST"
	if service == "bedrock-agent" {
		signing, method = "bedrock", "PUT"
	}
	data, _ := json.Marshal(body)
	s.send(signing, host, method, path, map[string]string{"Content-Type": "application/json"}, string(data))
}

// archive is the smallest package of a function.
func archive(t *testing.T) []byte {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	f, err := w.Create("index.py")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(f, "def handler(event, context):\n    return None\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestEmulator(t *testing.T) {
	address := os.Getenv("KESTREL_AWS_ENDPOINT")
	if address == "" {
		t.Skip("set KESTREL_AWS_ENDPOINT to an emulator on this machine")
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Hostname() != "127.0.0.1" && endpoint.Hostname() != "localhost" {
		t.Fatal("KESTREL_AWS_ENDPOINT has to be on this machine")
	}
	t.Setenv("HOME", t.TempDir())
	s := &seeder{t: t, endpoint: endpoint}
	made := s.seed()
	for _, line := range s.refused {
		t.Logf("emulator refused while seeding: %s", line)
	}

	env := map[string]string{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "emulator"}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	collector, err := aws.New(ctx, aws.Options{Endpoint: address, SampleData: true, Home: t.TempDir(),
		Getenv: func(k string) string { return env[k] },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Error("a command was run")
			return nil, context.Canceled
		}})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := collector.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range scan.Warnings {
		t.Logf("warning: %s", w)
	}
	account := collector.Source().ID
	nodes := map[string]model.Node{}
	for _, n := range scan.Nodes {
		nodes[n.ID] = n
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s: %v", n.ID, err)
		}
	}
	linked := func(from string, kind model.EdgeType, to string) bool {
		return slices.ContainsFunc(scan.Edges, func(e model.Edge) bool { return e.From == from && e.Type == kind && e.To == to })
	}
	machine := "machine:aws:arn:aws:ec2:us-east-1:" + account + ":instance/" + made.instance
	role := "identity:aws:arn:aws:iam::" + account + ":role/" + made.role
	private, public := "bucket:aws:arn:aws:s3:::"+made.private, "bucket:aws:arn:aws:s3:::"+made.public

	// What the lab has to find: a public bucket, and a way from an exposed
	// machine through its role to a bucket.
	if v := nodes[public].Properties[model.PropPublic]; v != true {
		t.Errorf("the public bucket: public = %v", v)
	}
	if !linked(model.InternetID, model.EdgeExposes, machine) {
		t.Errorf("the machine is not exposed: %v", nodes[machine].Properties)
	}
	if !linked(machine, model.EdgeRunsAs, role) {
		t.Error("the machine does not run as the role")
	}
	if !linked(role, model.EdgeCanRead, private) {
		t.Error("the role does not read the private bucket")
	}

	for _, n := range scan.Nodes {
		if n.Type == model.NodeCVE || model.Bool(n.Properties, model.PropStub) || model.String(n.Properties, model.PropRegion) != "us-east-1" &&
			n.Type != model.NodeBucket && n.Type != model.NodeAccount && !strings.Contains(n.ID, "kestrel-lab") && n.Type != model.NodeAccessKey {
			continue
		}
		native := model.String(n.Properties, model.PropNativeType)
		// The emulator starts with networks and rules of its own.
		if native == "AWS::EC2::Subnet" || native == "AWS::EC2::NetworkAcl" || native == "AWS::EC2::Image" {
			continue
		}
		data, _ := json.Marshal(n.Properties)
		t.Logf("node %s %s", n.ID, data)
	}
	for _, e := range scan.Edges {
		if e.Type != model.EdgeContains {
			data, _ := json.Marshal(e.Properties)
			t.Logf("edge %s -%s-> %s %s", e.From, e.Type, e.To, data)
		}
	}
	all, _ := json.Marshal(scan)
	for _, secret := range []string{"pass-word-42", "4012888888881881", "emulator-value"} {
		if bytes.Contains(all, []byte(secret)) {
			t.Errorf("the scan holds %q", secret)
		}
	}

	events, warnings, err := collector.Events(ctx, time.Now().Add(-time.Hour))
	t.Logf("events: %d, warnings %v, error %v", len(events), warnings, err)
}
