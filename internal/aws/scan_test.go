package aws

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const webPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::example-private","arn:aws:s3:::example-private/*"]}]}`

const webTrust = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`

const ciTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`

// exposedAccount is one with a public bucket, and an instance open to the
// internet whose role reads a private one.
func exposedAccount() map[string]reply {
	encoded := func(s string) string { return url.PathEscape(s) }
	return map[string]reply{
		"ec2:DescribeInstances@us-east-1": ok(`<DescribeInstancesResponse><reservationSet><item><ownerId>111122223333</ownerId><instancesSet><item>
			<instanceId>i-0aaaaaaaaaaaaaaa1</instanceId><imageId>ami-0bbbbbbbbbbbbbbb1</imageId><instanceState><name>running</name></instanceState>
			<launchTime>2026-05-01T10:00:00.000Z</launchTime><privateIpAddress>10.0.1.10</privateIpAddress><ipAddress>192.0.2.10</ipAddress>
			<vpcId>vpc-1</vpcId><subnetId>subnet-1</subnetId><groupSet><item><groupId>sg-1</groupId></item></groupSet>
			<iamInstanceProfile><arn>arn:aws:iam::111122223333:instance-profile/web</arn></iamInstanceProfile>
			<metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint><httpPutResponseHopLimit>1</httpPutResponseHopLimit></metadataOptions>
			<rootDeviceName>/dev/xvda</rootDeviceName><blockDeviceMapping><item><deviceName>/dev/xvda</deviceName><ebs><volumeId>vol-1</volumeId></ebs></item></blockDeviceMapping>
			<tagSet><item><key>Name</key><value>web</value></item><item><key>api_key</key><value>` + "sk-live-" + "0123456789abcdefghij" + `</value></item></tagSet>
			</item></instancesSet></item></reservationSet></DescribeInstancesResponse>`),
		"ec2:DescribeSecurityGroups@us-east-1": ok(`<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><groupName>web</groupName><vpcId>vpc-1</vpcId>
			<ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
			<item><ipProtocol>tcp</ipProtocol><fromPort>5432</fromPort><toPort>5432</toPort><ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`),
		"ec2:DescribeSubnets@us-east-1": ok(`<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><vpcId>vpc-1</vpcId><mapPublicIpOnLaunch>true</mapPublicIpOnLaunch></item></subnetSet></DescribeSubnetsResponse>`),
		"ec2:DescribeRouteTables@us-east-1": ok(`<DescribeRouteTablesResponse><routeTableSet><item><routeTableId>rtb-1</routeTableId><vpcId>vpc-1</vpcId>
			<associationSet><item><main>true</main></item></associationSet><routeSet><item><destinationCidrBlock>10.0.0.0/16</destinationCidrBlock><gatewayId>local</gatewayId></item>
			<item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-1</gatewayId><state>active</state></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`),
		"ec2:DescribeNetworkAcls@us-east-1": ok(aclXML(`<item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>`)),
		"ec2:DescribeVpcs@us-east-1":        ok(`<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>false</isDefault></item></vpcSet></DescribeVpcsResponse>`),
		"ec2:DescribeVolumes@us-east-1":     ok(`<DescribeVolumesResponse><volumeSet><item><volumeId>vol-1</volumeId><encrypted>false</encrypted><status>in-use</status><attachmentSet><item><instanceId>i-0aaaaaaaaaaaaaaa1</instanceId></item></attachmentSet></item></volumeSet></DescribeVolumesResponse>`),
		"ec2:DescribeSnapshots@us-east-1": ok(`<DescribeSnapshotsResponse><snapshotSet>
			<item><snapshotId>snap-00000000000000009</snapshotId><ownerId>801119661308</ownerId><volumeId>vol-1</volumeId><startTime>2026-05-30T00:00:00.000Z</startTime><status>completed</status></item>
			<item><snapshotId>snap-00000000000000001</snapshotId><volumeId>vol-1</volumeId><startTime>2026-01-01T00:00:00.000Z</startTime><status>completed</status><encrypted>false</encrypted></item>
			<item><snapshotId>snap-00000000000000002</snapshotId><volumeId>vol-1</volumeId><startTime>2026-03-01T00:00:00.000Z</startTime><status>completed</status><encrypted>false</encrypted></item>
			<item><snapshotId>snap-00000000000000003</snapshotId><volumeId>vol-1</volumeId><startTime>2026-05-01T00:00:00.000Z</startTime><status>pending</status><encrypted>false</encrypted></item>
			</snapshotSet></DescribeSnapshotsResponse>`),
		"ec2:DescribeSnapshotAttribute/snap-00000000000000001": ok(`<DescribeSnapshotAttributeResponse><createVolumePermission><item><group>all</group></item></createVolumePermission></DescribeSnapshotAttributeResponse>`),
		"ec2:DescribeSnapshotAttribute/snap-00000000000000002": ok(`<DescribeSnapshotAttributeResponse><createVolumePermission><item><userId>444455556666</userId></item></createVolumePermission></DescribeSnapshotAttributeResponse>`),
		"ec2:DescribeSnapshotAttribute/snap-00000000000000003": failure(403, "UnauthorizedOperation"),

		"iam:GetAccountAuthorizationDetails": ok(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><RoleDetailList>
			<member><RoleName>web</RoleName><Arn>arn:aws:iam::111122223333:role/web</Arn><CreateDate>2025-01-01T00:00:00Z</CreateDate>
			<AssumeRolePolicyDocument>` + encoded(webTrust) + `</AssumeRolePolicyDocument>
			<RolePolicyList><member><PolicyName>read</PolicyName><PolicyDocument>` + encoded(webPolicy) + `</PolicyDocument></member></RolePolicyList>
			<InstanceProfileList><member><Arn>arn:aws:iam::111122223333:instance-profile/web</Arn></member></InstanceProfileList></member>
			<member><RoleName>ci</RoleName><Arn>arn:aws:iam::111122223333:role/ci</Arn><AssumeRolePolicyDocument>` + encoded(ciTrust) + `</AssumeRolePolicyDocument></member>
			</RoleDetailList><IsTruncated>false</IsTruncated></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`),
		"iam:ListOpenIDConnectProviders": ok(`<ListOpenIDConnectProvidersResponse><ListOpenIDConnectProvidersResult><OpenIDConnectProviderList><member><Arn>arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com</Arn></member></OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`),

		"s3:ListBuckets": ok(`<ListAllMyBucketsResult><Buckets>
			<Bucket><Name>example-private</Name><BucketRegion>us-east-1</BucketRegion></Bucket>
			<Bucket><Name>example-public</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`),
		"s3:GetBucketAcl/example-public": ok(`<AccessControlPolicy><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`),
	}
}

func aclXML(entries string) string {
	return `<DescribeNetworkAclsResponse><networkAclSet><item><networkAclId>acl-1</networkAclId><vpcId>vpc-1</vpcId><default>true</default><entrySet>` + entries +
		`<item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>true</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
		<item><ruleNumber>32767</ruleNumber><protocol>-1</protocol><ruleAction>deny</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
		</entrySet><associationSet><item><subnetId>subnet-1</subnetId></item></associationSet></item></networkAclSet></DescribeNetworkAclsResponse>`
}

func TestExposedInstanceReachesPrivateBucket(t *testing.T) {
	f, scan := scanFake(t, exposedAccount())

	expect(t, scan, machineNode, map[string]any{
		model.PropInstanceID: "aws:i-0aaaaaaaaaaaaaaa1", model.PropExposed: true, model.PropOpenPorts: []string{"tcp/22"},
		model.PropPublicIP: "192.0.2.10", model.PropRunning: true, model.PropMetadataReachable: true, model.PropAWSIMDSv2: false,
		model.PropScanTarget: "ebs:snap-00000000000000002", model.PropScanTargetAt: "2026-03-01T00:00:00Z",
		model.PropAccount: testAccount, model.PropRegion: "us-east-1",
		model.PropTags: []string{"Name=web", "api_key=[hidden]"},
	})
	if got := edges(scan, model.InternetID, model.EdgeExposes); !slices.Contains(got, machineNode) || !slices.Contains(got, publicNode) || slices.Contains(got, privateNode) {
		t.Errorf("exposed: %v", got)
	}
	if got := edges(scan, machineNode, model.EdgeRunsAs); !slices.Equal(got, []string{roleNode}) {
		t.Errorf("runs as: %v", got)
	}
	if got := edges(scan, roleNode, model.EdgeCanRead); !slices.Contains(got, privateNode) {
		t.Errorf("the role reads: %v", got)
	}
	expect(t, scan, publicNode, map[string]any{model.PropPublic: true, model.PropExposed: true, model.PropPublicAccessBlock: false})
	expect(t, scan, privateNode, map[string]any{model.PropPublic: false, model.PropExposed: false, model.PropEncrypted: true, model.PropCustomerKey: false, model.PropVersioned: false, model.PropTLSRequired: false})
	expect(t, scan, roleNode, map[string]any{model.PropSignInName: "arn:aws:iam::111122223333:role/web", model.PropIdentityKind: "role"})
	expect(t, scan, "identity:aws:arn:aws:iam::111122223333:role/ci", map[string]any{
		model.PropFederatedSubjects: []string{"token.actions.githubusercontent.com *"},
		model.PropAssumableByAnyone: true, model.PropAWSAnyServiceAccount: false,
	})
	expect(t, scan, "snapshot:aws:arn:aws:ec2:us-east-1:111122223333:snapshot/snap-00000000000000001", map[string]any{model.PropPublic: true, model.PropSharedOutside: false})
	expect(t, scan, "snapshot:aws:arn:aws:ec2:us-east-1:111122223333:snapshot/snap-00000000000000002", map[string]any{model.PropPublic: false, model.PropSharedOutside: true})
	// The question about the third was refused, so it is unknown.
	expect(t, scan, "snapshot:aws:arn:aws:ec2:us-east-1:111122223333:snapshot/snap-00000000000000003", map[string]any{model.PropPublic: nil})
	expect(t, scan, "firewall:aws:arn:aws:ec2:us-east-1:111122223333:security-group/sg-1", map[string]any{
		model.PropAWSIngressPorts: []string{"tcp/22"}, model.PropAllowedCIDRs: []string{"0.0.0.0/0", "10.0.0.0/8"}})

	// A snapshot of another owner is not a resource of the account, and is not
	// what its disks are scanned from.
	for _, id := range ids(scan) {
		if strings.HasSuffix(id, "snap-00000000000000009") {
			t.Error("the snapshot of another account is listed")
		}
	}
	if scan.Complete || len(scan.Warnings) != 1 || !strings.Contains(scan.Warnings[0], "ec2:DescribeSnapshotAttribute was denied") {
		t.Errorf("warnings: %v", scan.Warnings)
	}
	data, _ := json.Marshal(scan)
	for _, secret := range []string{"0123456789abcdefghij", testEnv["AWS_SECRET_ACCESS_KEY"]} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the scan holds %q", secret)
		}
	}
	// Each request is signed for its service and region.
	for _, c := range f.calls {
		auth := c.header.Get("Authorization")
		service := map[string]string{"s3control": "s3", "bedrock-agent": "bedrock"}[c.service]
		if service == "" {
			service = c.service
		}
		region := c.region
		if c.service == "iam" {
			region = "us-east-1"
		}
		if !strings.Contains(auth, "/"+region+"/"+service+"/aws4_request") {
			t.Fatalf("%s:%s is signed with %q", c.service, c.op, auth)
		}
	}
	// A region that is not enabled is not asked.
	for _, c := range f.calls {
		if c.region == "ap-east-1" {
			t.Errorf("asked %s in a region that is not enabled", c.op)
		}
	}
}

// Each link of the way in is needed.
func TestEveryLinkOfTheWayIn(t *testing.T) {
	tests := []struct {
		name    string
		change  map[string]reply
		exposed any // nil: unknown
		reason  string
	}{
		{"open", nil, true, "public address"},
		{"no route", map[string]reply{"ec2:DescribeRouteTables@us-east-1": ok(`<DescribeRouteTablesResponse><routeTableSet><item><vpcId>vpc-1</vpcId><associationSet><item><main>true</main></item></associationSet>
			<routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><natGatewayId>nat-1</natGatewayId></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`)}, false, "no route"},
		{"its own table has no route", map[string]reply{"ec2:DescribeRouteTables@us-east-1": ok(`<DescribeRouteTablesResponse><routeTableSet>
			<item><vpcId>vpc-1</vpcId><associationSet><item><main>true</main></item></associationSet><routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-1</gatewayId></item></routeSet></item>
			<item><vpcId>vpc-1</vpcId><associationSet><item><subnetId>subnet-1</subnetId></item></associationSet><routeSet/></item></routeTableSet></DescribeRouteTablesResponse>`)}, false, "no route"},
		{"the ACL denies first", map[string]reply{"ec2:DescribeNetworkAcls@us-east-1": ok(aclXML(
			`<item><ruleNumber>90</ruleNumber><protocol>6</protocol><ruleAction>deny</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock><portRange><from>22</from><to>22</to></portRange></item>
			 <item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>`))}, false, "ACL"},
		{"the ACL denies only after it allowed", map[string]reply{"ec2:DescribeNetworkAcls@us-east-1": ok(aclXML(
			`<item><ruleNumber>110</ruleNumber><protocol>6</protocol><ruleAction>deny</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock><portRange><from>22</from><to>22</to></portRange></item>
			 <item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>`))}, true, "public address"},
		{"only some addresses", map[string]reply{"ec2:DescribeSecurityGroups@us-east-1": ok(`<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><ipPermissions><item><ipProtocol>-1</ipProtocol><ipRanges><item><cidrIp>203.0.113.0/24</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`)}, false, "no security group"},
		{"ping only", map[string]reply{"ec2:DescribeSecurityGroups@us-east-1": ok(`<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><ipPermissions><item><ipProtocol>icmp</ipProtocol><fromPort>-1</fromPort><toPort>-1</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`)}, false, "no security group"},
		{"groups unread", map[string]reply{"ec2:DescribeSecurityGroups@us-east-1": failure(403, "UnauthorizedOperation")}, nil, "security groups could not"},
		{"routes unread", map[string]reply{"ec2:DescribeRouteTables@us-east-1": failure(403, "UnauthorizedOperation")}, nil, "route"},
		{"ACLs unread", map[string]reply{"ec2:DescribeNetworkAcls@us-east-1": failure(403, "UnauthorizedOperation")}, nil, "network ACL could not"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			answers := exposedAccount()
			for k, v := range tt.change {
				answers[k] = v
			}
			_, scan := scanFake(t, answers)
			n := find(t, scan, machineNode)
			got, known := n.Properties[model.PropExposed]
			if tt.exposed == nil && known || tt.exposed != nil && got != tt.exposed {
				t.Errorf("exposed = %v (known %v)", got, known)
			}
			if reason := model.String(n.Properties, model.PropExposureReason); !strings.Contains(reason, tt.reason) {
				t.Errorf("reason %q", reason)
			}
			if linked := slices.Contains(edges(scan, model.InternetID, model.EdgeExposes), machineNode); linked != (tt.exposed == true) {
				t.Errorf("edge from the internet: %v", linked)
			}
		})
	}
}

// An account that holds nothing and refuses nothing is read completely.
func TestEmptyAccount(t *testing.T) {
	_, scan := scanFake(t, nil)
	if !scan.Complete || len(scan.Warnings) != 0 {
		t.Errorf("warnings: %v", scan.Warnings)
	}
	expect(t, scan, accountNode, map[string]any{
		model.PropAWSPasswordPolicy: false, model.PropAWSPasswordLength: 8, model.PropPublicAccessBlock: false,
		model.PropAWSEBSDefault: true, model.PropAWSAuditTrail: false, model.PropAWSThreatDetection: false,
		model.PropAWSThreatOff: []string{"eu-west-1", "us-east-1"}, model.PropAWSConfigRecording: false,
	})
	expect(t, scan, "identity:aws:arn:aws:iam::111122223333:root", map[string]any{
		model.PropIdentityKind: "root", model.PropMFA: true, model.PropAWSAccessKeys: 0})
}

// What is refused is unknown and named once, not one time for each resource.
func TestRefusalsAreUnknown(t *testing.T) {
	answers := exposedAccount()
	for _, op := range []string{"s3:GetBucketPolicyStatus", "s3:GetBucketPolicy", "s3:GetBucketAcl", "s3:GetBucketEncryption", "s3:GetPublicAccessBlock", "s3:GetBucketVersioning", "s3:GetBucketLogging"} {
		answers[op] = failure(403, "AccessDenied")
		delete(answers, op+"/example-public")
	}
	answers["s3control:GetPublicAccessBlock"] = failure(403, "AccessDenied")
	answers["iam:GetAccountPasswordPolicy"] = failure(403, "AccessDenied")
	answers["iam:GetAccountSummary"] = failure(403, "AccessDenied")
	answers["iam:GetCredentialReport"] = failure(403, "AccessDenied")
	answers["ec2:GetEbsEncryptionByDefault"] = failure(403, "UnauthorizedOperation")
	answers["cloudtrail:DescribeTrails"] = failure(400, "AccessDeniedException")
	answers["guardduty:ListDetectors"] = failure(403, "AccessDeniedException")
	answers["config:DescribeConfigurationRecorderStatus"] = failure(400, "AccessDeniedException")
	_, scan := scanFake(t, answers)

	expect(t, scan, publicNode, map[string]any{
		model.PropPublic: nil, model.PropExposed: nil, model.PropEncrypted: nil, model.PropVersioned: nil,
		model.PropLogging: nil, model.PropTLSRequired: nil, model.PropPublicAccessBlock: nil,
	})
	expect(t, scan, accountNode, map[string]any{
		model.PropAWSPasswordPolicy: nil, model.PropPublicAccessBlock: nil, model.PropAWSEBSDefault: nil,
		model.PropAWSAuditTrail: nil, model.PropAWSThreatDetection: nil, model.PropAWSConfigRecording: nil,
	})
	expect(t, scan, "identity:aws:arn:aws:iam::111122223333:root", map[string]any{model.PropMFA: nil, model.PropAWSAccessKeys: nil})
	if scan.Complete {
		t.Error("the scan is reported complete")
	}
	all := strings.Join(scan.Warnings, "\n")
	for _, want := range []string{
		"aws: s3:GetBucketAcl was denied for 2 buckets (example-private, example-public)",
		"aws: ec2:GetEbsEncryptionByDefault was denied for 2 regions (eu-west-1, us-east-1)",
		"aws: iam:GetAccountSummary was denied",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning %q in\n%s", want, all)
		}
	}
}

// A region setting is yes only when every region said so.
func TestOneRegionIsEnoughForNo(t *testing.T) {
	_, scan := scanFake(t, map[string]reply{
		"ec2:GetEbsEncryptionByDefault@eu-west-1":              ok(`<GetEbsEncryptionByDefaultResponse><ebsEncryptionByDefault>false</ebsEncryptionByDefault></GetEbsEncryptionByDefaultResponse>`),
		"guardduty:ListDetectors":                              ok(`{"detectorIds":["d1"]}`),
		"guardduty:GetDetector":                                ok(`{"status":"ENABLED"}`),
		"config:DescribeConfigurationRecorderStatus@us-east-1": ok(`{"ConfigurationRecordersStatus":[{"recording":true}]}`),
		"config:DescribeConfigurationRecorderStatus@eu-west-1": failure(400, "AccessDeniedException"),
	})
	expect(t, scan, accountNode, map[string]any{
		model.PropAWSEBSDefault: false, model.PropAWSEBSDefaultOff: []string{"eu-west-1"},
		model.PropAWSThreatDetection: true, model.PropAWSConfigRecording: nil,
	})
}

// A service the account has not turned on is not a gap.
func TestServiceNotTurnedOn(t *testing.T) {
	_, scan := scanFake(t, map[string]reply{
		"guardduty:ListDetectors":         failure(400, "SubscriptionRequiredException"),
		"ec2:DescribeInstances":           failure(401, "OptInRequired"),
		"secretsmanager:ListSecrets":      failure(400, "SubscriptionRequiredException"),
		"sagemaker:ListNotebookInstances": failure(400, "OptInRequired"),

		"config:DescribeConfigurationRecorderStatus": failure(400, "SubscriptionRequiredException"),
		"cloudtrail:DescribeTrails":                  failure(400, "OptInRequired"),
	})
	if !scan.Complete {
		t.Errorf("warnings: %v", scan.Warnings)
	}
	// What is not turned on does not watch or record.
	expect(t, scan, accountNode, map[string]any{model.PropAWSThreatDetection: false, model.PropAWSConfigRecording: false, model.PropAWSAuditTrail: false})
}

// A setting that could stop public access and was not read leaves the answer
// unknown; what AWS says about a bucket is not replaced by what the policy
// seems to say.
func TestWhatABucketIsKnownToBe(t *testing.T) {
	answers := exposedAccount()
	answers["s3:GetPublicAccessBlock/example-public"] = failure(403, "AccessDenied")
	_, scan := scanFake(t, answers)
	expect(t, scan, publicNode, map[string]any{model.PropPublic: nil, model.PropExposed: nil})

	answers = exposedAccount()
	answers["s3:GetBucketPolicy/example-private"] = ok(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-private/*"}]}`)
	answers["s3:GetBucketPolicyStatus/example-private"] = ok(`<PolicyStatus><IsPublic>FALSE</IsPublic></PolicyStatus>`)
	_, scan = scanFake(t, answers)
	expect(t, scan, privateNode, map[string]any{model.PropPublic: false})
}

// An answer that can not be read is not repeated: it may hold credentials or
// variables.
func TestUnreadableAnswerIsNotQuoted(t *testing.T) {
	const marker = "do-not-repeat-this"
	_, scan := scanFake(t, map[string]reply{
		"iam:GetAccountSummary":          ok("<GetAccountSummaryResponse><" + marker),
		"ec2:DescribeVolumes@us-east-1":  ok("<DescribeVolumesResponse><volumeSet><" + marker),
		"lambda:ListFunctions@us-east-1": ok(`{"Functions":[{"Environment":{"Variables":{"A":"` + marker + `"`),
	})
	data, _ := json.Marshal(scan)
	if scan.Complete || strings.Contains(string(data), marker) {
		t.Errorf("warnings: %v", scan.Warnings)
	}
}

// A load balancer without a scheme is not taken for an internal one.
func TestLoadBalancerWithoutAScheme(t *testing.T) {
	arn := "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/x/1"
	_, scan := scanFake(t, map[string]reply{"elasticloadbalancing:DescribeLoadBalancers@us-east-1": ok(
		`<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>` + arn +
			`</LoadBalancerArn><LoadBalancerName>x</LoadBalancerName></member></LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)})
	expect(t, scan, "load_balancer:aws:"+arn, map[string]any{model.PropExposed: nil, model.PropAWSInternetFacing: nil})
}
