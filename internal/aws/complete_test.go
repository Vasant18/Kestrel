package aws

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// ordinaryAccount holds the kinds of resource that are common and that a rule
// does not ask everything of: members of a database cluster, functions that are
// container images, balancers that only forward TCP or plain HTTP, keys that can
// not rotate. Every question is answered.
func ordinaryAccount() map[string]reply {
	const east = ":us-east-1:111122223333:"
	lb := "arn:aws:elasticloadbalancing" + east + "loadbalancer/"
	answers := everyService()
	answers["ec2:DescribeSnapshotAttribute/snap-00000000000000003"] = ok(`<DescribeSnapshotAttributeResponse><createVolumePermission/></DescribeSnapshotAttributeResponse>`)
	answers["ec2:DescribeImages@us-east-1"] = ok(`<DescribeImagesResponse><imagesSet><item><imageId>ami-0bbbbbbbbbbbbbbb1</imageId><name>base</name><isPublic>false</isPublic></item></imagesSet></DescribeImagesResponse>`)
	answers["iam:GetCredentialReport"] = ok(`<GetCredentialReportResponse><GetCredentialReportResult><Content>` + base64.StdEncoding.EncodeToString([]byte(
		"user,password_enabled,password_last_used,password_last_changed,mfa_active\n<root_account>,not_supported,N/A,not_supported,true\nalice,true,no_information,2026-05-01T00:00:00+00:00,true\n")) +
		`</Content></GetCredentialReportResult></GetCredentialReportResponse>`)
	answers["iam:GetAccountAuthorizationDetails"] = ok(strings.Replace(answers["iam:GetAccountAuthorizationDetails"].body, "<RoleDetailList>",
		`<UserDetailList><member><UserName>alice</UserName><Arn>arn:aws:iam::111122223333:user/alice</Arn></member></UserDetailList><RoleDetailList>`, 1))
	answers["iam:ListAccessKeys/alice"] = ok(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>AKIAIOSFODNN7EXAMPLE</AccessKeyId><Status>Active</Status><CreateDate>2026-05-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`)
	answers["iam:GetAccessKeyLastUsed/AKIAIOSFODNN7EXAMPLE"] = ok(`<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><AccessKeyLastUsed/></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`)

	// An Aurora cluster and its member.
	answers["rds:DescribeDBClusters@us-east-1"] = ok(`<DescribeDBClustersResponse><DescribeDBClustersResult><DBClusters><DBCluster><DBClusterIdentifier>shop</DBClusterIdentifier><DBClusterArn>arn:aws:rds` + east + `cluster:shop</DBClusterArn>
		<Engine>aurora-postgresql</Engine><StorageEncrypted>true</StorageEncrypted><BackupRetentionPeriod>7</BackupRetentionPeriod><DeletionProtection>true</DeletionProtection></DBCluster></DBClusters></DescribeDBClustersResult></DescribeDBClustersResponse>`)
	answers["rds:DescribeDBInstances@us-east-1"] = ok(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>shop-1</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds` + east + `db:shop-1</DBInstanceArn>
		<Engine>aurora-postgresql</Engine><DBClusterIdentifier>shop</DBClusterIdentifier><PubliclyAccessible>false</PubliclyAccessible><StorageEncrypted>true</StorageEncrypted></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`)

	// A function that is a container image, and one with a runtime.
	answers["lambda:ListFunctions@us-east-1"] = ok(`{"Functions":[{"FunctionName":"image","FunctionArn":"arn:aws:lambda` + east + `function:image","PackageType":"Image"},
		{"FunctionName":"zip","FunctionArn":"arn:aws:lambda` + east + `function:zip","PackageType":"Zip","Runtime":"python3.13"}]}`)
	answers["lambda:GetPolicy/image"] = failure(404, "ResourceNotFoundException")
	answers["lambda:GetPolicy/zip"] = failure(404, "ResourceNotFoundException")

	// A balancer that forwards TCP, one that serves HTTP only, and one that only
	// redirects.
	balancer := func(name, kind, scheme string) string {
		return `<member><LoadBalancerArn>` + lb + name + `</LoadBalancerArn><LoadBalancerName>` + name + `</LoadBalancerName><Scheme>` + scheme + `</Scheme><Type>` + kind + `</Type>
			<VpcId>vpc-1</VpcId><AvailabilityZones><member><SubnetId>subnet-1</SubnetId></member></AvailabilityZones>` +
			map[bool]string{true: `<SecurityGroups><member>sg-lb</member></SecurityGroups>`}[kind == "application"] + `</member>`
	}
	listeners := func(port, protocol string) reply {
		return ok(`<DescribeListenersResponse><DescribeListenersResult><Listeners><member><Port>` + port + `</Port><Protocol>` + protocol + `</Protocol></member></Listeners></DescribeListenersResult></DescribeListenersResponse>`)
	}
	answers["elasticloadbalancing:DescribeLoadBalancers@us-east-1"] = ok(`<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers>` +
		balancer("tcp", "network", "internet-facing") + balancer("plain", "application", "internal") +
		`</LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
	answers["elasticloadbalancing:DescribeListeners/"+lb+"tcp"] = listeners("5432", "TCP")
	answers["elasticloadbalancing:DescribeListeners/"+lb+"plain"] = listeners("80", "HTTP")
	answers["elasticloadbalancing:DescribeTargetGroups@us-east-1"] = ok(`<DescribeTargetGroupsResponse/>`)

	// A signing key, which AWS can not rotate.
	answers["kms:DescribeKey/k-1"] = ok(`{"KeyMetadata":{"KeyManager":"CUSTOMER","KeyState":"Enabled","KeySpec":"RSA_2048","Origin":"AWS_KMS"}}`)
	// The policy that a topic is made with.
	answers["sns:GetTopicAttributes"] = ok(`<GetTopicAttributesResponse><GetTopicAttributesResult><Attributes><entry><key>Policy</key><value>{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["SNS:Publish","SNS:Subscribe"],"Resource":"arn:aws:sns` + east + `alerts","Condition":{"StringEquals":{"AWS:SourceOwner":"111122223333"}}}]}</value></entry></Attributes></GetTopicAttributesResult></GetTopicAttributesResponse>`)
	answers["ecr:GetRegistryScanningConfiguration"] = ok(`{"scanningConfiguration":{"scanType":"BASIC","rules":[]}}`)
	return answers
}

// An account that can be read in full is judged in full: a rule that asks about
// something a resource can not have must not apply to it.
func TestAReadableAccountIsJudgedInFull(t *testing.T) {
	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	set := &rules.Set{Paths: builtin.Paths}
	for _, r := range builtin.Posture {
		if r.Provider == model.SourceAWS {
			set.Posture = append(set.Posture, r)
		}
	}
	withoutTrail := ordinaryAccount()
	withoutTrail["cloudtrail:DescribeTrails"] = ok(`{"trailList":[]}`)
	for name, answers := range map[string]map[string]reply{"with a trail": ordinaryAccount(), "without one": withoutTrail, "with nothing": nil} {
		_, scan := scanFake(t, answers, func(o *Options) { o.SampleData = true })
		if !scan.Complete {
			t.Errorf("%s: the scan has warnings:\n%s", name, strings.Join(scan.Warnings, "\n"))
		}
		// Looking for vulnerabilities is a step of its own; here it has run.
		for _, n := range scan.Nodes {
			switch n.Type {
			case model.NodeMachine, model.NodeWorkload, model.NodeFunction:
				n.Properties[model.PropCVEScan] = model.CVEScanOK
			}
		}
		_, evaluation := graph.Judge([]model.Scan{*scan}, set, testNow)
		if !evaluation.Complete {
			t.Errorf("%s: not judged:\n%s", name, strings.Join(evaluation.Warnings, "\n"))
		}
		for _, check := range evaluation.Checks {
			if check.Unknown != 0 {
				t.Errorf("%s: %s is unknown for %d resources", name, check.RuleID, check.Unknown)
			}
		}
	}
}
