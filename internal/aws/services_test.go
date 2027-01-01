package aws

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// The answers below follow the response forms of the API references.
func everyService() map[string]reply {
	const east = "arn:aws:%s:us-east-1:111122223333:"
	at := func(service, resource string) string { return strings.Replace(east, "%s", service, 1) + resource }
	secret := "p@ss-" + "word-value-123"
	answers := exposedAccount()
	for k, v := range map[string]reply{
		"elasticloadbalancing:DescribeLoadBalancers@us-east-1": ok(`<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member>
			<LoadBalancerArn>` + at("elasticloadbalancing", "loadbalancer/app/front/1") + `</LoadBalancerArn><LoadBalancerName>front</LoadBalancerName>
			<Scheme>internet-facing</Scheme><Type>application</Type><VpcId>vpc-1</VpcId><SecurityGroups><member>sg-lb</member></SecurityGroups>
			<AvailabilityZones><member><SubnetId>subnet-1</SubnetId></member></AvailabilityZones></member></LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`),
		"ec2:DescribeSecurityGroups@us-east-1": ok(`<DescribeSecurityGroupsResponse><securityGroupInfo>
			<item><groupId>sg-1</groupId><groupName>web</groupName><vpcId>vpc-1</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item>
			<item><groupId>sg-lb</groupId><groupName>default</groupName><vpcId>vpc-1</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>0</fromPort><toPort>65535</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item>
			</securityGroupInfo></DescribeSecurityGroupsResponse>`),
		"elasticloadbalancing:DescribeListeners": ok(`<DescribeListenersResponse><DescribeListenersResult><Listeners>
			<member><Port>443</Port><Protocol>HTTPS</Protocol><SslPolicy>ELBSecurityPolicy-TLS13-1-2-2021-06</SslPolicy></member>
			<member><Port>80</Port><Protocol>HTTP</Protocol><DefaultActions><member><Type>forward</Type></member></DefaultActions></member>
			</Listeners></DescribeListenersResult></DescribeListenersResponse>`),
		"elasticloadbalancing:DescribeTargetGroups@us-east-1": ok(`<DescribeTargetGroupsResponse><DescribeTargetGroupsResult><TargetGroups>
			<member><TargetGroupArn>` + at("elasticloadbalancing", "targetgroup/web/1") + `</TargetGroupArn><TargetType>instance</TargetType><LoadBalancerArns><member>` + at("elasticloadbalancing", "loadbalancer/app/front/1") + `</member></LoadBalancerArns></member>
			<member><TargetGroupArn>` + at("elasticloadbalancing", "targetgroup/api/1") + `</TargetGroupArn><TargetType>ip</TargetType><LoadBalancerArns><member>` + at("elasticloadbalancing", "loadbalancer/app/front/1") + `</member></LoadBalancerArns></member>
			</TargetGroups></DescribeTargetGroupsResult></DescribeTargetGroupsResponse>`),
		"elasticloadbalancing:DescribeTargetHealth/" + at("elasticloadbalancing", "targetgroup/web/1"): ok(`<DescribeTargetHealthResponse><DescribeTargetHealthResult><TargetHealthDescriptions>
			<member><Target><Id>i-0aaaaaaaaaaaaaaa1</Id><Port>80</Port></Target><TargetHealth><State>unhealthy</State></TargetHealth></member></TargetHealthDescriptions></DescribeTargetHealthResult></DescribeTargetHealthResponse>`),

		"rds:DescribeDBInstances@us-east-1": ok(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance>
			<DBInstanceIdentifier>orders</DBInstanceIdentifier><DBInstanceArn>` + at("rds", "db:orders") + `</DBInstanceArn><Engine>postgres</Engine>
			<PubliclyAccessible>true</PubliclyAccessible><StorageEncrypted>false</StorageEncrypted><BackupRetentionPeriod>0</BackupRetentionPeriod>
			<DeletionProtection>false</DeletionProtection><Endpoint><Port>5432</Port></Endpoint>
			<VpcSecurityGroups><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-lb</VpcSecurityGroupId></VpcSecurityGroupMembership></VpcSecurityGroups>
			<DBSubnetGroup><Subnets><Subnet><SubnetIdentifier>subnet-1</SubnetIdentifier></Subnet></Subnets></DBSubnetGroup>
			</DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`),
		"rds:DescribeDBSnapshots@us-east-1":     ok(`<DescribeDBSnapshotsResponse><DescribeDBSnapshotsResult><DBSnapshots><DBSnapshot><DBSnapshotIdentifier>copy</DBSnapshotIdentifier><DBSnapshotArn>` + at("rds", "snapshot:copy") + `</DBSnapshotArn><Encrypted>false</Encrypted></DBSnapshot></DBSnapshots></DescribeDBSnapshotsResult></DescribeDBSnapshotsResponse>`),
		"rds:DescribeDBSnapshotAttributes/copy": ok(`<DescribeDBSnapshotAttributesResponse><DescribeDBSnapshotAttributesResult><DBSnapshotAttributesResult><DBSnapshotAttributes><DBSnapshotAttribute><AttributeName>restore</AttributeName><AttributeValues><AttributeValue>all</AttributeValue></AttributeValues></DBSnapshotAttribute></DBSnapshotAttributes></DBSnapshotAttributesResult></DescribeDBSnapshotAttributesResult></DescribeDBSnapshotAttributesResponse>`),

		"dynamodb:ListTables@us-east-1":      ok(`{"TableNames":["users"]}`),
		"dynamodb:DescribeTable/users":       ok(`{"Table":{"TableArn":"` + at("dynamodb", "table/users") + `","CreationDateTime":1.7e9,"DeletionProtectionEnabled":false}}`),
		"dynamodb:DescribeContinuousBackups": ok(`{"ContinuousBackupsDescription":{"PointInTimeRecoveryDescription":{"PointInTimeRecoveryStatus":"DISABLED"}}}`),
		"dynamodb:GetResourcePolicy":         failure(400, "PolicyNotFoundException"),

		"lambda:ListFunctions@us-east-1": ok(`{"Functions":[{"FunctionName":"hook","FunctionArn":"` + at("lambda", "function:hook") + `","Runtime":"python3.8",
			"Role":"arn:aws:iam::111122223333:role/web","Environment":{"Variables":{"DB_PASSWORD":"` + secret + `","STAGE":"prod"}}}]}`),
		"lambda:GetPolicy/hook":              ok(`{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunctionUrl\",\"Resource\":\"*\",\"Condition\":{\"StringEquals\":{\"lambda:FunctionUrlAuthType\":\"NONE\"}}},{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunction\",\"Resource\":\"*\",\"Condition\":{\"Bool\":{\"lambda:InvokedViaFunctionUrl\":\"true\"}}}]}"}`),
		"lambda:ListFunctionUrlConfigs/hook": ok(`{"FunctionUrlConfigs":[{"FunctionArn":"` + at("lambda", "function:hook") + `","AuthType":"NONE","CreationTime":"2026-02-01T00:00:00Z"}]}`),

		"ecs:ListClusters@us-east-1": ok(`{"clusterArns":["` + at("ecs", "cluster/main") + `"]}`),
		"ecs:ListServices":           ok(`{"serviceArns":["` + at("ecs", "service/main/api") + `"]}`),
		"ecs:DescribeServices": ok(`{"services":[{"serviceArn":"` + at("ecs", "service/main/api") + `","serviceName":"api","clusterArn":"` + at("ecs", "cluster/main") + `",
			"taskDefinition":"` + at("ecs", "task-definition/api:3") + `","loadBalancers":[{"targetGroupArn":"` + at("elasticloadbalancing", "targetgroup/api/1") + `"}],
			"networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-1"],"securityGroups":["sg-1"],"assignPublicIp":"DISABLED"}}}],"failures":[]}`),
		"ecs:DescribeTaskDefinition": ok(`{"taskDefinition":{"taskRoleArn":"arn:aws:iam::111122223333:role/web","networkMode":"awsvpc",
			"containerDefinitions":[{"name":"app","image":"111122223333.dkr.ecr.us-east-1.amazonaws.com/api:1.2","privileged":true,"user":"root",
			"environment":[{"name":"API_TOKEN","value":"` + secret + `"}],"mountPoints":[{"sourceVolume":"sock","containerPath":"/var/run/docker.sock"}]}],
			"volumes":[{"name":"sock","host":{"sourcePath":"/var/run/docker.sock"}}]}}`),

		"eks:ListClusters@us-east-1": ok(`{"clusters":["prod"]}`),
		"eks:DescribeCluster/prod": ok(`{"cluster":{"name":"prod","arn":"` + at("eks", "cluster/prod") + `","endpoint":"https://ABC123.gr7.us-east-1.eks.amazonaws.com","version":"1.31",
			"resourcesVpcConfig":{"endpointPublicAccess":true,"publicAccessCidrs":["0.0.0.0/0"]},"logging":{"clusterLogging":[{"types":["api","audit"],"enabled":false}]},
			"identity":{"oidc":{"issuer":"https://oidc.eks.us-east-1.amazonaws.com/id/ABC123"}}}}`),
		"eks:ListNodegroups/prod":                ok(`{"nodegroups":["ng"]}`),
		"eks:DescribeNodegroup/ng":               ok(`{"nodegroup":{"nodeRole":"arn:aws:iam::111122223333:role/node"}}`),
		"eks:ListPodIdentityAssociations/prod":   ok(`{"associations":[{"associationId":"a-1","namespace":"shop","serviceAccount":"api"}]}`),
		"eks:DescribePodIdentityAssociation/a-1": ok(`{"association":{"roleArn":"arn:aws:iam::111122223333:role/web","namespace":"shop","serviceAccount":"api"}}`),

		"ecr:DescribeRepositories@us-east-1": ok(`{"repositories":[{"repositoryArn":"` + at("ecr", "repository/api") + `","repositoryName":"api","imageTagMutability":"MUTABLE","imageScanningConfiguration":{"scanOnPush":false},"encryptionConfiguration":{"encryptionType":"AES256"}}]}`),
		"ecr:GetRepositoryPolicy":            failure(400, "RepositoryPolicyNotFoundException"),

		"secretsmanager:ListSecrets@us-east-1": ok(`{"SecretList":[{"ARN":"` + at("secretsmanager", "secret:db-AbCdEf") + `","Name":"db","LastAccessedDate":1700000000}]}`),
		"secretsmanager:GetResourcePolicy":     ok(`{"Name":"db"}`),
		"kms:ListKeys@us-east-1":               ok(`{"Keys":[{"KeyId":"k-1","KeyArn":"` + at("kms", "key/k-1") + `"},{"KeyId":"k-aws","KeyArn":"` + at("kms", "key/k-aws") + `"}],"Truncated":false}`),
		"kms:DescribeKey/k-1":                  ok(`{"KeyMetadata":{"KeyManager":"CUSTOMER","KeyState":"Enabled","KeySpec":"SYMMETRIC_DEFAULT","Origin":"AWS_KMS","CreationDate":1.7e9}}`),
		"kms:DescribeKey/k-aws":                ok(`{"KeyMetadata":{"KeyManager":"AWS","KeyState":"Enabled"}}`),
		"kms:GetKeyRotationStatus/k-1":         ok(`{"KeyRotationEnabled":false}`),
		"kms:GetKeyPolicy/k-1":                 ok(`{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::111122223333:root\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"}`),

		"sqs:ListQueues@us-east-1": ok(`{"QueueUrls":["https://sqs.us-east-1.amazonaws.com/111122223333/jobs"]}`),
		"sqs:GetQueueAttributes":   ok(`{"Attributes":{"QueueArn":"` + at("sqs", "jobs") + `","SqsManagedSseEnabled":"false","Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"sqs:SendMessage\",\"Resource\":\"*\"}]}"}}`),
		"sns:ListTopics@us-east-1": ok(`<ListTopicsResponse><ListTopicsResult><Topics><member><TopicArn>` + at("sns", "alerts") + `</TopicArn></member></Topics></ListTopicsResult></ListTopicsResponse>`),
		"sns:GetTopicAttributes":   ok(`<GetTopicAttributesResponse><GetTopicAttributesResult><Attributes><entry><key>KmsMasterKeyId</key><value>k-1</value></entry></Attributes></GetTopicAttributesResult></GetTopicAttributesResponse>`),

		"cloudtrail:DescribeTrails":    ok(`{"trailList":[{"Name":"org","TrailARN":"` + at("cloudtrail", "trail/org") + `","HomeRegion":"us-east-1","IsMultiRegionTrail":true,"LogFileValidationEnabled":false,"S3BucketName":"example-private"}]}`),
		"cloudtrail:GetTrailStatus":    ok(`{"IsLogging":true}`),
		"cloudtrail:GetEventSelectors": ok(`{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":true}]}`),

		"sagemaker:ListNotebookInstances@us-east-1":                ok(`{"NotebookInstances":[{"NotebookInstanceName":"lab","NotebookInstanceArn":"` + at("sagemaker", "notebook-instance/lab") + `"}]}`),
		"sagemaker:DescribeNotebookInstance/lab":                   ok(`{"DirectInternetAccess":"Enabled","RootAccess":"Enabled","RoleArn":"arn:aws:iam::111122223333:role/web","InstanceMetadataServiceConfiguration":{"MinimumInstanceMetadataServiceVersion":"1"}}`),
		"sagemaker:ListEndpoints@us-east-1":                        ok(`{"Endpoints":[{"EndpointName":"m","EndpointArn":"` + at("sagemaker", "endpoint/m") + `","EndpointStatus":"InService"}]}`),
		"bedrock-agent:ListAgents@us-east-1":                       ok(`{"agentSummaries":[{"agentId":"AG1","agentName":"helper","agentStatus":"PREPARED"}]}`),
		"bedrock-agent:GetAgent/AG1":                               ok(`{"agent":{"agentArn":"` + at("bedrock", "agent/AG1") + `","agentResourceRoleArn":"arn:aws:iam::111122223333:role/web"}}`),
		"bedrock:GetModelInvocationLoggingConfiguration@us-east-1": ok(`{}`),
		"bedrock:ListCustomModels@us-east-1":                       ok(`{"modelSummaries":[{"modelArn":"` + at("bedrock", "custom-model/x") + `","modelName":"x","creationTime":"2026-01-02T03:04:05Z"}]}`),
	} {
		answers[k] = v
	}
	return answers
}

func TestEveryService(t *testing.T) {
	_, scan := scanFake(t, everyService())
	arn := func(service, resource string) string {
		return ":aws:arn:aws:" + service + ":us-east-1:111122223333:" + resource
	}
	lb := "load_balancer" + arn("elasticloadbalancing", "loadbalancer/app/front/1")
	db := "database" + arn("rds", "db:orders")
	fn := "function" + arn("lambda", "function:hook")
	svc := "workload" + arn("ecs", "service/main/api")
	cluster := "cluster" + arn("eks", "cluster/prod")
	key := "key" + arn("kms", "key/k-1")

	for id, want := range map[string]map[string]any{
		lb:                                       {model.PropExposed: true, model.PropOpenPorts: []string{"tcp/80", "tcp/443"}, model.PropTLSRequired: false, model.PropMinTLS: 1.2, model.PropAWSInternetFacing: true},
		db:                                       {model.PropExposed: true, model.PropOpenPorts: []string{"tcp/5432"}, model.PropEncrypted: false, model.PropBackup: false, model.PropDeletionProtection: false, model.PropEngine: "postgres"},
		"snapshot" + arn("rds", "snapshot:copy"): {model.PropPublic: true, model.PropEncrypted: false},
		"database" + arn("dynamodb", "table/users"): {model.PropEncrypted: true, model.PropCustomerKey: false, model.PropBackup: false, model.PropDeletionProtection: false},
		fn: {model.PropExposed: true, model.PropPublic: true, model.PropAWSURLAuth: "none", model.PropAWSRuntime: "python3.8"},
		svc: {model.PropExposed: false, model.PropPrivileged: true, model.PropIsRoot: true, model.PropLogging: false,
			model.PropImage: "111122223333.dkr.ecr.us-east-1.amazonaws.com/api:1.2"},
		cluster: {model.PropEndpoint: "abc123.gr7.us-east-1.eks.amazonaws.com", model.PropExposed: true, model.PropLogging: false,
			model.PropAWSSecretsEncrypted: false, model.PropAWSOIDCIssuer: "oidc.eks.us-east-1.amazonaws.com/id/ABC123",
			model.PropAWSNodeRoles: []string{"arn:aws:iam::111122223333:role/node"}},
		"registry" + arn("ecr", "repository/api"):                  {model.PropAWSScanOnPush: false, model.PropAWSImmutableTags: false, model.PropCustomerKey: false},
		"secret_store" + arn("secretsmanager", "secret:db-AbCdEf"): {model.PropRotation: false, model.PropCustomerKey: false, model.PropEncrypted: true},
		key:                            {model.PropRotation: false, model.PropActive: true},
		"queue" + arn("sqs", "jobs"):   {model.PropEncrypted: false, model.PropTLSRequired: false, model.PropPublic: true},
		"queue" + arn("sns", "alerts"): {model.PropEncrypted: true, model.PropCustomerKey: true},
		accountNode:                    {model.PropAWSAuditTrail: true, model.PropLogValidation: false, model.PropAWSAuditEncrypted: false},
		privateNode:                    {model.PropAWSAuditLogBucket: true, model.PropLogging: false},
		"ai_service" + arn("sagemaker", "notebook-instance/lab"):  {model.PropAWSDirectInternet: true, model.PropAWSRootAccess: true, model.PropAWSIMDSv2: false, model.PropCustomerKey: false},
		"ai_service" + arn("bedrock", "agent/AG1"):                {model.PropAWSGuardrail: false, model.PropAISystem: true},
		"ai_service" + arn("bedrock", "model-invocation-logging"): {model.PropAWSModelLogging: false},
		"identity:aws:arn:aws:iam::111122223333:role/web": {model.PropFederatedSubjects: []string{
			"endpoint:abc123.gr7.us-east-1.eks.amazonaws.com system:serviceaccount:shop:api"}},
	} {
		expect(t, scan, id, want)
	}

	for from, want := range map[string][]string{fn: {roleNode}, svc: {roleNode}} {
		if got := edges(scan, from, model.EdgeRunsAs); !slices.Equal(got, want) {
			t.Errorf("%s runs as %v", from, got)
		}
	}
	if got := edges(scan, lb, model.EdgeRoutesTo); !slices.Equal(got, []string{machineNode, svc}) {
		t.Errorf("the load balancer routes to %v", got)
	}
	exposed := edges(scan, model.InternetID, model.EdgeExposes)
	for _, id := range []string{lb, db, fn, cluster} {
		if !slices.Contains(exposed, id) {
			t.Errorf("%s has no edge from the internet", id)
		}
	}
	if got := edges(scan, svc, model.EdgeHasSecret); len(got) != 1 {
		t.Errorf("secrets of the service: %v", got)
	}
	if got := edges(scan, fn, model.EdgeHasSecret); len(got) != 1 {
		t.Errorf("secrets of the function: %v", got)
	}
	if got := edges(scan, svc, model.EdgeUsesImage); !slices.Equal(got, []string{"image:ref:111122223333.dkr.ecr.us-east-1.amazonaws.com/api:1.2"}) {
		t.Errorf("images: %v", got)
	}
	if got := edges(scan, svc, model.EdgeMounts); len(got) != 1 {
		t.Errorf("mounts: %v", got)
	}
	if got := edges(scan, "queue"+arn("sns", "alerts"), model.EdgeUsesKey); !slices.Equal(got, []string{key}) {
		t.Errorf("topic key: %v", got)
	}

	data, _ := json.Marshal(scan)
	if strings.Contains(string(data), "word-value") {
		t.Error("the value of a variable is in the scan")
	}
	// The one warning is the snapshot question that the account refuses.
	if len(scan.Warnings) != 1 {
		t.Errorf("warnings:\n%s", strings.Join(scan.Warnings, "\n"))
	}
	// Every resource says where it is.
	for _, n := range scan.Nodes {
		switch n.Type {
		case model.NodeInternet, model.NodeDataClass, model.NodeImage, model.NodeSecret, model.NodeHostPath:
			continue
		}
		if model.Bool(n.Properties, model.PropStub) {
			continue
		}
		for _, p := range []string{model.PropProvider, model.PropAccount, model.PropNativeType} {
			if model.String(n.Properties, p) == "" {
				t.Errorf("%s has no %s", n.ID, p)
			}
		}
		if n.Type != model.NodeAccount && n.Type != model.NodeAccessKey && !slices.Contains(edges(scan, accountNode, model.EdgeContains), n.ID) {
			t.Errorf("the account does not contain %s", n.ID)
		}
	}
}

func TestSampledData(t *testing.T) {
	card := "4111 1111 1111 " + "1111"
	var rows strings.Builder
	for _, n := range []string{"4111111111111111", "4012888888881881", "5555555555554444", "378282246310005", "6011111111111117"} {
		rows.WriteString("customer," + n + "\n")
	}
	answers := exposedAccount()
	answers["s3:ListObjectsV2/example-private"] = ok(`<ListBucketResult><Contents><Key>exports/cards+2026.csv</Key><Size>200</Size></Contents>
		<Contents><Key>old.csv</Key><Size>10</Size><StorageClass>GLACIER</StorageClass></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`)
	answers["s3:GetObject/example-private/exports/cards 2026.csv"] = reply{status: 206, body: rows.String() + card}
	// The other bucket is in another region, and says so.
	answers["s3:ListObjectsV2/example-public@us-east-1"] = reply{status: 301, body: `<Error><Code>PermanentRedirect</Code></Error>`, header: map[string]string{"x-amz-bucket-region": "eu-west-1"}}

	f, scan := scanFake(t, answers, func(o *Options) { o.SampleData = true })
	expect(t, scan, privateNode, map[string]any{model.PropDataScan: "ok"})
	if got := edges(scan, privateNode, model.EdgeHoldsData); !slices.Contains(got, "data:payment-card") {
		t.Errorf("data found: %v", got)
	}
	data, _ := json.Marshal(scan)
	if strings.Contains(string(data), "4012888888881881") {
		t.Error("a sampled value is in the scan")
	}
	for _, c := range f.asked("s3:GetObject") {
		if c.header.Get("Range") != "bytes=0-262143" || !strings.Contains(c.header.Get("Authorization"), "SignedHeaders=host;range;") {
			t.Errorf("range %q, %s", c.header.Get("Range"), c.header.Get("Authorization"))
		}
	}
	if len(f.asked("s3:GetObject")) != 1 {
		t.Errorf("objects read: %d", len(f.asked("s3:GetObject")))
	}
	regions := []string{}
	for _, c := range f.asked("s3:ListObjectsV2") {
		if c.arg == "example-public" {
			regions = append(regions, c.region)
		}
	}
	if !slices.Equal(regions, []string{"us-east-1", "eu-west-1"}) {
		t.Errorf("the bucket was asked in %v", regions)
	}
}

// Without --sample-data no object is listed or read.
func TestNoSamplingUnlessAsked(t *testing.T) {
	f, scan := scanFake(t, exposedAccount())
	if len(f.asked("s3:ListObjectsV2"))+len(f.asked("s3:GetObject")) != 0 {
		t.Error("objects were asked for")
	}
	expect(t, scan, privateNode, map[string]any{model.PropDataScan: nil})
}

func TestPagesStopAtARepeatedToken(t *testing.T) {
	_, scan := scanFake(t, map[string]reply{
		"dynamodb:ListTables@us-east-1": ok(`{"TableNames":[],"LastEvaluatedTableName":"again"}`),
	})
	if all := strings.Join(scan.Warnings, "\n"); !strings.Contains(all, "dynamodb:ListTables failed") || !strings.Contains(all, "same page") {
		t.Errorf("warnings: %s", all)
	}
}

// Names and tags come from outside: they are bounded and can not break an
// address.
func TestHostileNames(t *testing.T) {
	answers := map[string]reply{
		"ec2:DescribeRegions":        ok(`<DescribeRegionsResponse><regionInfo><item><regionName>evil.example.com/</regionName></item><item><regionName>us-east-1</regionName></item></regionInfo></DescribeRegionsResponse>`),
		"s3:ListBuckets":             ok(`<ListAllMyBucketsResult><Buckets><Bucket><Name>../../etc</Name></Bucket><Bucket><Name>a?acl</Name></Bucket><Bucket><Name>fine</Name><BucketRegion>x.example.com</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`),
		"eks:ListClusters@us-east-1": ok(`{"clusters":["..","a/b?x=1"]}`),
	}
	f, scan := scanFake(t, answers)
	for _, c := range f.calls {
		if c.region != "" && c.region != "us-east-1" {
			t.Errorf("asked in region %q", c.region)
		}
		if c.service == "s3" && c.arg != "" && c.arg != "fine" {
			t.Errorf("asked about bucket %q", c.arg)
		}
		if c.service == "eks" && c.op == "DescribeCluster" && c.path != "/clusters/a%2Fb%3Fx%3D1" {
			t.Errorf("path %q", c.path)
		}
	}
	if scan.Complete {
		t.Error("names that were left out are not reported")
	}
	// A region that is not one is dropped before anything is built from it.
	if all := strings.Join(scan.Warnings, "\n"); strings.Contains(all, "evil") {
		t.Errorf("warnings: %s", all)
	}
}

// Every rule asks about something the collector really sets: on an account with
// one of everything, each rule judges at least one resource.
func TestEveryRuleIsJudgedOnAScan(t *testing.T) {
	answers := everyService()
	answers["ec2:DescribeImages@us-east-1"] = ok(`<DescribeImagesResponse><imagesSet><item><imageId>ami-0bbbbbbbbbbbbbbb1</imageId><name>base</name><isPublic>false</isPublic><creationDate>2026-01-01T00:00:00.000Z</creationDate></item></imagesSet></DescribeImagesResponse>`)
	answers["iam:GetCredentialReport"] = ok(`<GetCredentialReportResponse><GetCredentialReportResult><Content>` + base64.StdEncoding.EncodeToString([]byte(
		"user,password_enabled,password_last_used,password_last_changed,mfa_active\n<root_account>,not_supported,N/A,not_supported,true\nalice,true,2026-01-01T00:00:00+00:00,2025-01-01T00:00:00+00:00,false\n")) +
		`</Content></GetCredentialReportResult></GetCredentialReportResponse>`)
	answers["iam:GetAccountAuthorizationDetails"] = ok(strings.Replace(answers["iam:GetAccountAuthorizationDetails"].body, "<RoleDetailList>",
		`<UserDetailList><member><UserName>alice</UserName><Arn>arn:aws:iam::111122223333:user/alice</Arn></member></UserDetailList><RoleDetailList>`, 1))
	answers["iam:ListAccessKeys/alice"] = ok(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>AKIAIOSFODNN7EXAMPLE</AccessKeyId><Status>Active</Status><CreateDate>2025-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`)
	answers["iam:GetAccessKeyLastUsed/AKIAIOSFODNN7EXAMPLE"] = ok(`<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><AccessKeyLastUsed><LastUsedDate>2026-01-01T00:00:00Z</LastUsedDate></AccessKeyLastUsed></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`)
	_, scan := scanFake(t, answers)

	expect(t, scan, "identity:aws:arn:aws:iam::111122223333:user/alice", map[string]any{
		model.PropMFA: false, model.PropConsoleAccess: true, model.PropAWSPasswordUnused: 151, model.PropAWSAccessKeys: 1})
	expect(t, scan, "access_key:aws:arn:aws:iam::111122223333:access-key/AKIAIOSFODNN7EXAMPLE", map[string]any{
		model.PropActive: true, model.PropUnusedDays: 151, model.PropKeyID: "AKIAIOSFODNN7EXAMPLE", model.PropCreatedAt: "2025-01-01T00:00:00Z"})

	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Posture {
		if r.Provider != model.SourceAWS {
			continue
		}
		judged := false
		for _, n := range scan.Nodes {
			if n.Type != r.Resource || model.Bool(n.Properties, model.PropStub) {
				continue
			}
			if v, _ := graph.JudgePosture(&r, n, testNow); v == graph.Fails || v == graph.Passes {
				judged = true
				break
			}
		}
		if !judged {
			t.Errorf("%s judges nothing", r.ID)
		}
	}
}
