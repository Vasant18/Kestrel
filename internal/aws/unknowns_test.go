package aws

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// unresolved makes the addresses that start with one of the prefixes unknown to
// the name service.
type unresolved struct {
	real     sender
	prefixes []string
}

func (u unresolved) Do(ctx context.Context, op string, r *http.Request, sign func(*http.Request) error) ([]byte, http.Header, error) {
	for _, p := range u.prefixes {
		if strings.HasPrefix(r.Host, p) {
			return nil, nil, fmt.Errorf("%s: %s: %w", op, r.Host, &net.DNSError{Err: "no such host", Name: r.Host, IsNotFound: true})
		}
	}
	return u.real.Do(ctx, op, r, sign)
}

func TestARegionThatDoesNotAnswerIsAGap(t *testing.T) {
	_, endpoint := newFake(t, nil)
	c, err := New(context.Background(), testOptions(t, endpoint, testEnv))
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	c.client.api = unresolved{c.client.api, []string{"guardduty.", "config.eu-west-1.", "bedrock"}}
	scan, err := c.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(scan.Warnings, "\n")
	for _, want := range []string{"guardduty:ListDetectors failed", "config:DescribeConfigurationRecorderStatus failed"} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning %q in\n%s", want, all)
		}
	}
	// Bedrock is not offered in every region, so its missing address says so.
	if strings.Contains(all, "bedrock") {
		t.Errorf("warnings: %s", all)
	}
	expect(t, scan, accountNode, map[string]any{model.PropAWSThreatDetection: nil})
}

func TestARegionTheAccountDoesNotHave(t *testing.T) {
	for _, regions := range [][]string{{"us-east-1", "us-esat-1"}, {"us-esat-1"}} {
		f, scan := scanFake(t, nil, func(o *Options) { o.Regions = regions })
		if all := strings.Join(scan.Warnings, "\n"); !strings.Contains(all, "us-esat-1") || scan.Complete {
			t.Errorf("%v: warnings %q", regions, all)
		}
		for _, call := range f.calls {
			if call.region == "us-esat-1" && call.service != "sts" && call.op != "DescribeRegions" {
				t.Errorf("%v: asked %s:%s in a region the account does not have", regions, call.service, call.op)
			}
		}
		if len(regions) == 1 {
			// Nothing answered about any region.
			expect(t, scan, accountNode, map[string]any{
				model.PropAWSThreatDetection: nil, model.PropAWSConfigRecording: nil,
				model.PropAWSEBSDefault: nil, model.PropAWSAuditTrail: nil,
			})
		}
	}
}

func TestNothingIsYesWithoutAnAnswer(t *testing.T) {
	s := &scan{b: model.NewBuilder(), accountNode: accountNode}
	s.b.Add(model.Node{ID: accountNode, Type: model.NodeAccount})
	var none regionAnswers
	none.set(s, model.PropAWSThreatDetection, model.PropAWSThreatOff)
	if n, _ := s.b.Node(accountNode); len(n.Properties) != 0 {
		t.Errorf("%v", n.Properties)
	}
}

// An address on a secondary private address is a way in too.
func TestElasticAddressOnASecondaryAddress(t *testing.T) {
	answers := exposedAccount()
	old := answers["ec2:DescribeInstances@us-east-1"].body
	old = strings.Replace(old, "<ipAddress>192.0.2.10</ipAddress>", "", 1)
	old = strings.Replace(old, "<tagSet>", `<networkInterfaceSet><item><subnetId>subnet-1</subnetId><groupSet><item><groupId>sg-1</groupId></item></groupSet>
		<attachment><deviceIndex>0</deviceIndex></attachment><privateIpAddressesSet><item><privateIpAddress>10.0.1.10</privateIpAddress><primary>true</primary></item>
		<item><privateIpAddress>10.0.1.11</privateIpAddress><association><publicIp>198.51.100.7</publicIp></association></item></privateIpAddressesSet></item></networkInterfaceSet><tagSet>`, 1)
	answers["ec2:DescribeInstances@us-east-1"] = ok(old)
	_, scan := scanFake(t, answers)
	expect(t, scan, machineNode, map[string]any{model.PropExposed: true, model.PropPublicIP: "198.51.100.7", model.PropPublicEndpoint: true})
}

const serviceNode = "workload:aws:arn:aws:ecs:us-east-1:111122223333:service/main/api"

func ecsAnswers(network string) map[string]reply {
	answers := exposedAccount()
	answers["ecs:ListClusters@us-east-1"] = ok(`{"clusterArns":["arn:aws:ecs:us-east-1:111122223333:cluster/main"]}`)
	answers["ecs:ListServices"] = ok(`{"serviceArns":["arn:aws:ecs:us-east-1:111122223333:service/main/api"]}`)
	answers["ecs:DescribeServices"] = ok(`{"services":[{"serviceArn":"arn:aws:ecs:us-east-1:111122223333:service/main/api","serviceName":"api",
		"taskDefinition":"api:1","networkConfiguration":{"awsvpcConfiguration":` + network + `}}]}`)
	answers["ecs:DescribeTaskDefinition"] = ok(`{"taskDefinition":{"networkMode":"awsvpc","containerDefinitions":[{"name":"a","image":"example.com/a:1"}]}}`)
	return answers
}

func groupsAnswer(groups string) reply {
	return ok(`<DescribeSecurityGroupsResponse><securityGroupInfo>` + groups + `</securityGroupInfo></DescribeSecurityGroupsResponse>`)
}

func group(id, name string, from, to int, cidr string) string {
	rangeTag, element := "ipRanges", "cidrIp"
	if strings.Contains(cidr, ":") {
		rangeTag, element = "ipv6Ranges", "cidrIpv6"
	}
	return fmt.Sprintf(`<item><groupId>%s</groupId><groupName>%s</groupName><vpcId>vpc-1</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>%d</fromPort><toPort>%d</toPort><%s><item><%s>%s</%s></item></%s></item></ipPermissions></item>`,
		id, name, from, to, rangeTag, element, cidr, element, rangeTag)
}

func TestServiceWithoutSecurityGroups(t *testing.T) {
	answers := ecsAnswers(`{"subnets":["subnet-1"],"assignPublicIp":"ENABLED"}`)
	answers["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(group("sg-default", "default", 80, 80, "0.0.0.0/0"))
	_, scan := scanFake(t, answers)
	expect(t, scan, serviceNode, map[string]any{model.PropExposed: true, model.PropOpenPorts: []string{"tcp/80"}})

	// Without the default group in the list, what it lets in is unknown.
	answers["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(group("sg-other", "web", 80, 80, "0.0.0.0/0"))
	_, scan = scanFake(t, answers)
	expect(t, scan, serviceNode, map[string]any{model.PropExposed: nil})
}

func TestServiceInADualStackSubnet(t *testing.T) {
	answers := ecsAnswers(`{"subnets":["subnet-1"],"securityGroups":["sg-1"],"assignPublicIp":"DISABLED"}`)
	answers["ec2:DescribeSubnets@us-east-1"] = ok(`<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><vpcId>vpc-1</vpcId>
		<ipv6CidrBlockAssociationSet><item><ipv6CidrBlock>2001:db8:1::/64</ipv6CidrBlock></item></ipv6CidrBlockAssociationSet></item></subnetSet></DescribeSubnetsResponse>`)
	answers["ec2:DescribeRouteTables@us-east-1"] = ok(`<DescribeRouteTablesResponse><routeTableSet><item><vpcId>vpc-1</vpcId><associationSet><item><main>true</main></item></associationSet>
		<routeSet><item><destinationIpv6CidrBlock>::/0</destinationIpv6CidrBlock><gatewayId>igw-1</gatewayId></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`)
	answers["ec2:DescribeNetworkAcls@us-east-1"] = ok(aclXML(`<item><ruleNumber>101</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item>
		<item><ruleNumber>101</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>true</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item>`))
	answers["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(group("sg-1", "web", 80, 80, "::/0"))
	_, scan := scanFake(t, answers)
	expect(t, scan, serviceNode, map[string]any{model.PropExposed: nil})

	// With a public IPv4 address too, the ports that only IPv6 reaches may be open
	// as well, so the list of ports is not known.
	dual := `<item><groupId>sg-1</groupId><vpcId>vpc-1</vpcId><ipPermissions>` +
		`<item><ipProtocol>tcp</ipProtocol><fromPort>80</fromPort><toPort>80</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>` +
		`<item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item></ipPermissions></item>`
	both := ecsAnswers(`{"subnets":["subnet-1"],"securityGroups":["sg-1"],"assignPublicIp":"ENABLED"}`)
	for _, name := range []string{"ec2:DescribeSubnets@us-east-1", "ec2:DescribeRouteTables@us-east-1", "ec2:DescribeNetworkAcls@us-east-1"} {
		both[name] = answers[name]
	}
	both["ec2:DescribeRouteTables@us-east-1"] = ok(`<DescribeRouteTablesResponse><routeTableSet><item><vpcId>vpc-1</vpcId><associationSet><item><main>true</main></item></associationSet>
		<routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-1</gatewayId></item><item><destinationIpv6CidrBlock>::/0</destinationIpv6CidrBlock><gatewayId>igw-1</gatewayId></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`)
	both["ec2:DescribeNetworkAcls@us-east-1"] = ok(aclXML(`<item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
		<item><ruleNumber>101</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item>
		<item><ruleNumber>101</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>true</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item>`))
	both["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(dual)
	_, dualScan := scanFake(t, both)
	expect(t, dualScan, serviceNode, map[string]any{model.PropExposed: true, model.PropOpenPorts: nil})

	// With no way in over IPv6 either, the answer is no.
	answers["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(group("sg-1", "web", 80, 80, "0.0.0.0/0"))
	_, scan = scanFake(t, answers)
	expect(t, scan, serviceNode, map[string]any{model.PropExposed: false})
}

const privateBucketPolicy = "s3:GetBucketPolicy/example-private"

func TestTrailBucketIsAnsweredForEveryBucket(t *testing.T) {
	_, scan := scanFake(t, exposedAccount())
	expect(t, scan, privateNode, map[string]any{model.PropAWSAuditLogBucket: false})
	answers := exposedAccount()
	answers["cloudtrail:DescribeTrails@eu-west-1"] = failure(400, "AccessDeniedException")
	_, scan = scanFake(t, answers)
	expect(t, scan, privateNode, map[string]any{model.PropAWSAuditLogBucket: nil})
}

func TestArchivedObjectsAreNotAClearSample(t *testing.T) {
	answers := exposedAccount()
	answers["s3:ListObjectsV2/example-private"] = ok(`<ListBucketResult><Contents><Key>a.csv</Key><Size>10</Size><StorageClass>GLACIER</StorageClass></Contents>
		<Contents><Key>b.csv</Key><Size>10</Size><StorageClass>DEEP_ARCHIVE</StorageClass></Contents></ListBucketResult>`)
	_, scan := scanFake(t, answers, func(o *Options) { o.SampleData = true })
	expect(t, scan, privateNode, map[string]any{model.PropDataScan: "skipped"})
}

func TestRequiringTLSCoversTheObjects(t *testing.T) {
	const bucket, objects = `"arn:aws:s3:::example-private"`, `"arn:aws:s3:::example-private/*"`
	deny := func(action, resource string) string {
		return `{"Effect":"Deny","Principal":"*","Action":` + action + `,` + resource + `,"Condition":{"Bool":{"aws:SecureTransport":"false"}}}`
	}
	on := func(r ...string) string { return `"Resource":[` + strings.Join(r, ",") + `]` }
	tests := []struct {
		name       string
		statements []string
		want       any
	}{
		{"everything", []string{deny(`"s3:*"`, on(bucket, objects))}, true},
		{"any resource", []string{deny(`"s3:*"`, `"Resource":"*"`)}, true},
		{"the bucket only", []string{deny(`"s3:*"`, on(bucket))}, false},
		{"some objects only", []string{deny(`"s3:*"`, on(`"arn:aws:s3:::example-private/logs/*"`))}, false},
		{"another bucket", []string{deny(`"s3:*"`, on(`"arn:aws:s3:::example-other/*"`))}, false},
		{"reads only", []string{deny(`"s3:GetObject"`, on(objects))}, false},
		{"reads and writes", []string{deny(`["s3:GetObject","s3:PutObject"]`, on(objects))}, true},
		{"one statement each", []string{deny(`"s3:GetObject"`, on(objects)), deny(`"s3:PutObject"`, on(objects))}, true},
		{"an exception by resource", []string{deny(`"s3:*"`, `"NotResource":"arn:aws:s3:::example-private/public/*"`)}, nil},
	}
	for _, tt := range tests {
		answers := exposedAccount()
		answers[privateBucketPolicy] = ok(`{"Version":"2012-10-17","Statement":[` + strings.Join(tt.statements, ",") + `]}`)
		_, scan := scanFake(t, answers)
		n := find(t, scan, privateNode)
		if got, known := n.Properties[model.PropTLSRequired]; tt.want == nil && known || tt.want != nil && got != tt.want {
			t.Errorf("%s: tls_required = %v (known %v)", tt.name, got, known)
		}
	}
}

// A port that is not in the groups that were read may be in one that was not.
func TestGroupsReadInPart(t *testing.T) {
	answers := everyService()
	answers["rds:DescribeDBInstances@us-east-1"] = ok(strings.Replace(answers["rds:DescribeDBInstances@us-east-1"].body,
		"<VpcSecurityGroupId>sg-lb</VpcSecurityGroupId>", "<VpcSecurityGroupId>sg-1</VpcSecurityGroupId></VpcSecurityGroupMembership><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-gone</VpcSecurityGroupId>", 1))
	answers["ec2:DescribeInstances@us-east-1"] = ok(strings.Replace(answers["ec2:DescribeInstances@us-east-1"].body,
		"<groupSet><item><groupId>sg-1</groupId></item></groupSet>", "<groupSet><item><groupId>sg-1</groupId></item><item><groupId>sg-gone</groupId></item></groupSet>", 1))
	_, scan := scanFake(t, answers)
	// The database listens on 5432, which the group that was read does not open.
	expect(t, scan, "database:aws:arn:aws:rds:us-east-1:111122223333:db:orders", map[string]any{model.PropExposed: nil, model.PropOpenPorts: nil})
	// The machine is reachable for certain, but what else is open is not known.
	expect(t, scan, machineNode, map[string]any{model.PropExposed: true, model.PropOpenPorts: nil})
	if !slices.Contains(edges(scan, model.InternetID, model.EdgeExposes), machineNode) {
		t.Error("no edge from the internet")
	}
}

func TestTrailThatLeavesEventsOut(t *testing.T) {
	answers := everyService()
	answers["cloudtrail:GetEventSelectors"] = ok(`{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":true,"ExcludeManagementEventSources":["kms.amazonaws.com"]}]}`)
	_, scan := scanFake(t, answers)
	expect(t, scan, accountNode, map[string]any{model.PropAWSAuditTrail: false})
}

func TestDualStackWithoutAPublicIPv4(t *testing.T) {
	arn := "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/front/1"
	answers := everyService()
	answers["elasticloadbalancing:DescribeLoadBalancers@us-east-1"] = ok(strings.Replace(answers["elasticloadbalancing:DescribeLoadBalancers@us-east-1"].body,
		"<Type>application</Type>", "<Type>application</Type><IpAddressType>dualstack-without-public-ipv4</IpAddressType>", 1))
	// Its group and subnet let IPv4 in, and IPv6 not.
	_, scan := scanFake(t, answers)
	expect(t, scan, "load_balancer:aws:"+arn, map[string]any{model.PropExposed: false})
}

func TestIAMTags(t *testing.T) {
	answers := exposedAccount()
	answers["iam:GetAccountAuthorizationDetails"] = ok(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult>
		<UserDetailList><member><UserName>alice</UserName><Arn>arn:aws:iam::111122223333:user/alice</Arn><Tags><member><Key>team</Key><Value>payments</Value></member></Tags></member></UserDetailList>
		<RoleDetailList><member><RoleName>web</RoleName><Arn>arn:aws:iam::111122223333:role/web</Arn><Tags><member><Key>app</Key><Value>shop</Value></member></Tags></member></RoleDetailList>
		</GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
	_, scan := scanFake(t, answers)
	expect(t, scan, "identity:aws:arn:aws:iam::111122223333:user/alice", map[string]any{model.PropTags: []string{"team=payments"}})
	expect(t, scan, roleNode, map[string]any{model.PropTags: []string{"app=shop"}})
}

func TestScanningSetForTheRegistry(t *testing.T) {
	node := "registry:aws:arn:aws:ecr:us-east-1:111122223333:repository/team/api"
	config := func(kind, rule string) reply {
		rules := ""
		if rule != "" {
			frequency, filter, _ := strings.Cut(rule, " ")
			rules = `{"scanFrequency":"` + frequency + `","repositoryFilters":[{"filter":"` + filter + `","filterType":"WILDCARD"}]}`
		}
		return ok(`{"scanningConfiguration":{"scanType":"` + kind + `","rules":[` + rules + `]}}`)
	}
	tests := []struct {
		name     string
		onPush   bool
		registry reply
		want     any
	}{
		{"repository setting", true, config("BASIC", ""), true},
		{"nothing", false, config("BASIC", ""), false},
		{"a basic rule", false, config("BASIC", "SCAN_ON_PUSH *"), true},
		{"a rule for names that hold the word", false, config("BASIC", "SCAN_ON_PUSH api"), true},
		{"a rule for names that start so", false, config("BASIC", "SCAN_ON_PUSH api*"), false},
		{"a rule for others leaves it manual", true, config("BASIC", "SCAN_ON_PUSH web"), false},
		{"continuous", false, config("ENHANCED", "CONTINUOUS_SCAN team/*"), true},
		{"enhanced without a rule for it", true, config("ENHANCED", "SCAN_ON_PUSH web"), false},
		{"registry not read, setting off", false, failure(400, "AccessDeniedException"), nil},
		{"registry not read, setting on", true, failure(400, "AccessDeniedException"), nil},
	}
	for _, tt := range tests {
		_, scan := scanFake(t, map[string]reply{
			"ecr:DescribeRepositories@us-east-1":   ok(fmt.Sprintf(`{"repositories":[{"repositoryArn":"arn:aws:ecr:us-east-1:111122223333:repository/team/api","repositoryName":"team/api","imageScanningConfiguration":{"scanOnPush":%v}}]}`, tt.onPush)),
			"ecr:GetRegistryScanningConfiguration": tt.registry,
		})
		n := find(t, scan, node)
		if got, known := n.Properties[model.PropAWSScanOnPush]; tt.want == nil && known || tt.want != nil && got != tt.want {
			t.Errorf("%s: scan on push = %v (known %v)", tt.name, got, known)
		}
	}
}

func TestUnreadTrustIsUnknown(t *testing.T) {
	answers := exposedAccount()
	answers["iam:GetAccountAuthorizationDetails"] = ok(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><RoleDetailList>
		<member><RoleName>web</RoleName><Arn>arn:aws:iam::111122223333:role/web</Arn><AssumeRolePolicyDocument>not-a-policy</AssumeRolePolicyDocument></member>
		</RoleDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
	_, scan := scanFake(t, answers)
	expect(t, scan, roleNode, map[string]any{model.PropAWSAnyServiceAccount: nil, model.PropAssumableByAnyone: nil})
}

// failedControls judges one resource by every AWS rule and returns the controls
// that its findings fail.
func failedControls(t *testing.T, kind model.NodeType, properties map[string]any) []string {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range set.Posture {
		if r.Provider != model.SourceAWS || r.Resource != kind {
			continue
		}
		if v, _ := graph.JudgePosture(&r, model.Node{Type: kind, Properties: properties}, testNow); v == graph.Fails {
			for framework, ids := range r.Controls {
				for _, id := range ids {
					out = append(out, framework+" "+id)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// A finding fails the control it is about and no other.
func TestAFindingFailsOnlyItsControls(t *testing.T) {
	type props = map[string]any
	group := func(more props) props {
		more[model.PropNativeType] = "AWS::EC2::SecurityGroup"
		return more
	}
	tests := []struct {
		name       string
		kind       model.NodeType
		properties props
		must, not  []string
	}{
		{"SSH open over IPv4", model.NodeFirewall, group(props{model.PropAWSIngressPorts: []string{"tcp/22"}, model.PropAWSIngressV4: []string{"tcp/22"}, model.PropAWSIngressV6: []string{}}),
			[]string{"cis-aws-5.0.0 5.3"}, []string{"cis-aws-5.0.0 5.4"}},
		{"SSH open over IPv6", model.NodeFirewall, group(props{model.PropAWSIngressPorts: []string{"tcp/22"}, model.PropAWSIngressV4: []string{}, model.PropAWSIngressV6: []string{"tcp/22"}}),
			[]string{"cis-aws-5.0.0 5.4"}, []string{"cis-aws-5.0.0 5.3"}},
		{"default group with its own rules", model.NodeFirewall, group(props{model.PropAWSDefault: true, model.PropAWSHasRules: true}),
			[]string{"cis-aws-5.0.0 5.5"}, []string{"soc2 CC6.6", "iso-27001-2022 A.8.20"}},
		{"network ACL as AWS makes it", model.NodeFirewall, props{model.PropNativeType: "AWS::EC2::NetworkAcl", model.PropAWSIngressPorts: []string{"all"}, model.PropAWSIngressV4: []string{"all"}},
			[]string{"cis-aws-5.0.0 5.2"}, []string{"pci-dss-4.0 1.3.1", "soc2 CC6.6"}},
		{"a password policy of 12 characters that keeps 5", model.NodeAccount, props{model.PropAWSPasswordLength: 12, model.PropAWSPasswordReuse: 5},
			[]string{"cis-aws-5.0.0 1.7", "cis-aws-5.0.0 1.8"}, []string{"pci-dss-4.0 8.3.6", "pci-dss-4.0 8.3.7"}},
		{"a key idle for 50 days", model.NodeAccessKey, props{model.PropActive: true, model.PropUnusedDays: 50},
			[]string{"cis-aws-5.0.0 1.11"}, []string{"pci-dss-4.0 8.2.6"}},
		{"a database with a public address that nothing reaches", model.NodeDatabase, props{model.PropNativeType: "AWS::RDS::DBInstance", model.PropPublicEndpoint: true, model.PropExposed: false},
			[]string{"cis-aws-5.0.0 2.2.3"}, []string{"pci-dss-4.0 1.4.4"}},
		{"an administrator", model.NodeIdentity, props{model.PropIdentityKind: "user", model.PropAdmin: true},
			nil, []string{"cis-aws-5.0.0 1.15"}},
		{"a policy that allows everything", model.NodeIdentity, props{model.PropIdentityKind: "role", model.PropAWSFullAccess: true},
			[]string{"cis-aws-5.0.0 1.15"}, nil},
		{"volumes not encrypted by default", model.NodeAccount, props{model.PropAWSEBSDefault: false},
			[]string{"cis-aws-5.0.0 5.1.1"}, []string{"pci-dss-4.0 3.5.1"}},
		{"a database that is not encrypted", model.NodeDatabase, props{model.PropNativeType: "AWS::RDS::DBInstance", model.PropEncrypted: false},
			[]string{"pci-dss-4.0 3.5.1"}, []string{"pci-dss-4.0 8.3.2"}},
		{"a secret that is not rotated", model.NodeSecretStore, props{model.PropRotation: false},
			[]string{"pci-dss-4.0 8.6.3"}, []string{"pci-dss-4.0 8.3.9"}},
		{"trail files under no KMS key", model.NodeAccount, props{model.PropAWSAuditTrail: true, model.PropAWSAuditEncrypted: false},
			[]string{"cis-aws-5.0.0 3.5"}, []string{"pci-dss-4.0 10.3.2"}},
	}
	for _, tt := range tests {
		got := failedControls(t, tt.kind, tt.properties)
		for _, c := range tt.must {
			if !slices.Contains(got, c) {
				t.Errorf("%s: %s is not failed (%v)", tt.name, c, got)
			}
		}
		for _, c := range tt.not {
			if slices.Contains(got, c) {
				t.Errorf("%s: %s is failed", tt.name, c)
			}
		}
	}
}

// Only a policy that is attached counts, and only one that allows every action
// on every resource.
func TestFullAccessPolicy(t *testing.T) {
	doc := func(action, resource string) string {
		return `{"Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"` + resource + `"}]}`
	}
	managed := func(name, text string) string {
		return `<member><Arn>arn:aws:iam::111122223333:policy/` + name + `</Arn><PolicyVersionList><member><Document>` + text + `</Document><IsDefaultVersion>true</IsDefaultVersion></member></PolicyVersionList></member>`
	}
	attach := func(name string) string {
		return `<AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::111122223333:policy/` + name + `</PolicyArn></member></AttachedManagedPolicies>`
	}
	answers := map[string]reply{"iam:GetAccountAuthorizationDetails": ok(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult>
		<GroupDetailList><member><GroupName>ops</GroupName><Arn>arn:aws:iam::111122223333:group/ops</Arn>` + attach("all") + `</member></GroupDetailList>
		<UserDetailList>
		<member><UserName>direct</UserName><Arn>arn:aws:iam::111122223333:user/direct</Arn>` + attach("all") + `</member>
		<member><UserName>grouped</UserName><Arn>arn:aws:iam::111122223333:user/grouped</Arn><GroupList><member>ops</member></GroupList></member>
		<member><UserName>inline</UserName><Arn>arn:aws:iam::111122223333:user/inline</Arn><UserPolicyList><member><PolicyName>p</PolicyName><PolicyDocument>` + doc("*", "*") + `</PolicyDocument></member></UserPolicyList></member>
		<member><UserName>iam-only</UserName><Arn>arn:aws:iam::111122223333:user/iam-only</Arn>` + attach("iam") + `</member>
		</UserDetailList><Policies>` + managed("all", doc("*", "*")) + managed("iam", doc("iam:*", "*")) + `</Policies>
		</GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)}
	_, scan := scanFake(t, answers)
	const arn = "identity:aws:arn:aws:iam::111122223333:"
	for name, want := range map[string]bool{"group/ops": true, "user/direct": true, "user/grouped": false, "user/inline": false, "user/iam-only": false} {
		expect(t, scan, arn+name, map[string]any{model.PropAWSFullAccess: want})
	}
}

// A known administrator does not count as escalating, so it is reported once.
// Rights that lead to more count even when it is unknown whether they already
// are all there is.
func TestEscalationAndAdministratorAreReportedOnce(t *testing.T) {
	type props = map[string]any
	judged := func(p props) []string {
		set, err := rules.Builtin()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range set.Posture {
			if r.ID != "AWS-IAM-007" && r.ID != "AWS-IAM-008" {
				continue
			}
			if v, _ := graph.JudgePosture(&r, model.Node{Type: r.Resource, Properties: p}, testNow); v == graph.Fails {
				out = append(out, r.ID)
			}
		}
		return out
	}
	if got := judged(props{model.PropIdentityKind: "role", model.PropEscalates: true}); !slices.Equal(got, []string{"AWS-IAM-008"}) {
		t.Errorf("escalates, admin unknown: %v", got)
	}

	// The evaluation of the policies gives an administrator escalates false.
	_, scan := scanFake(t, map[string]reply{"iam:GetAccountAuthorizationDetails": ok(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult>
		<UserDetailList><member><UserName>boss</UserName><Arn>arn:aws:iam::111122223333:user/boss</Arn><UserPolicyList><member><PolicyName>p</PolicyName>
		<PolicyDocument>{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}</PolicyDocument></member></UserPolicyList></member></UserDetailList>
		</GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)})
	boss := find(t, scan, "identity:aws:arn:aws:iam::111122223333:user/boss")
	if got := judged(boss.Properties); !slices.Equal(got, []string{"AWS-IAM-007"}) {
		t.Errorf("an administrator: %v (%v)", got, boss.Properties)
	}
}
