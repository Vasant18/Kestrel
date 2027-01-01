package aws_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type props = map[string]any

func ec2Type(native string, more props) props {
	more[model.PropNativeType] = native
	return more
}

// For every rule: what fails it and what passes it. A resource for which the
// rule applies and that lacks what the rule asks about is unknown.
var ruleCases = map[string]struct{ fails, passes props }{
	"AWS-IAM-001": {props{"identity_kind": "root", "mfa": false}, props{"identity_kind": "root", "mfa": true}},
	"AWS-IAM-002": {props{"identity_kind": "root", model.PropAWSAccessKeys: 1}, props{"identity_kind": "root", model.PropAWSAccessKeys: 0}},
	"AWS-IAM-003": {props{"identity_kind": "user", "console_access": true, "mfa": false}, props{"identity_kind": "user", "console_access": true, "mfa": true}},
	"AWS-IAM-004": {props{"active": true, "created_at": "2025-01-01T00:00:00Z"}, props{"active": true, "created_at": "2026-05-01T00:00:00Z"}},
	"AWS-IAM-005": {props{"active": true, "unused_days": 45}, props{"active": true, "unused_days": 44}},
	"AWS-IAM-006": {props{"identity_kind": "user", "console_access": true, model.PropAWSPasswordUnused: 90}, props{"identity_kind": "user", "console_access": true, model.PropAWSPasswordUnused: 1}},
	"AWS-IAM-007": {props{"identity_kind": "user", "admin": true}, props{"identity_kind": "user", "admin": false}},
	"AWS-IAM-008": {props{"identity_kind": "role", "admin": false, "escalates": true}, props{"identity_kind": "role", "admin": false, "escalates": false}},
	"AWS-IAM-009": {props{"identity_kind": "role", "assumable_by_anyone": true}, props{"identity_kind": "role", "assumable_by_anyone": false}},
	"AWS-IAM-010": {props{"identity_kind": "role", model.PropAWSAnyServiceAccount: true}, props{"identity_kind": "role", model.PropAWSAnyServiceAccount: false}},
	"AWS-IAM-011": {props{model.PropAWSPasswordLength: 8}, props{model.PropAWSPasswordLength: 14}},
	"AWS-IAM-012": {props{model.PropAWSPasswordReuse: 0}, props{model.PropAWSPasswordReuse: 24}},
	"AWS-IAM-013": {props{"identity_kind": "user", model.PropAWSFullAccess: true}, props{"identity_kind": "user", model.PropAWSFullAccess: false}},
	"AWS-S3-001":  {props{"public": true}, props{"public": false}},
	"AWS-S3-002":  {props{"public_access_block": false}, props{"public_access_block": true}},
	"AWS-S3-003":  {props{"public_access_block": false}, props{"public_access_block": true}},
	"AWS-S3-004":  {props{"tls_required": false}, props{"tls_required": true}},
	"AWS-S3-005":  {props{"versioned": false}, props{"versioned": true}},
	"AWS-S3-006":  {props{"encrypted": false}, props{"encrypted": true}},
	"AWS-EC2-001": {ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressV4: []string{"tcp/22"}}), ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressV4: []string{"tcp/443"}})},
	"AWS-EC2-011": {ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressV6: []string{"all"}}), ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressV6: []string{}})},
	"AWS-EC2-002": {ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressPorts: []string{"all"}}), ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSIngressPorts: []string{}})},
	"AWS-EC2-003": {ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSDefault: true, model.PropAWSHasRules: true}), ec2Type("AWS::EC2::SecurityGroup", props{model.PropAWSDefault: true, model.PropAWSHasRules: false})},
	"AWS-EC2-004": {ec2Type("AWS::EC2::NetworkAcl", props{model.PropAWSIngressV4: []string{"all"}}), ec2Type("AWS::EC2::NetworkAcl", props{model.PropAWSIngressV4: []string{"tcp/443"}})},
	"AWS-EC2-005": {props{model.PropAWSIMDSv2: false}, props{model.PropAWSIMDSv2: true}},
	"AWS-EC2-006": {props{"encrypted": false}, props{"encrypted": true}},
	"AWS-EC2-007": {props{model.PropAWSEBSDefault: false}, props{model.PropAWSEBSDefault: true}},
	"AWS-EC2-008": {ec2Type("AWS::EC2::Snapshot", props{"public": true}), ec2Type("AWS::EC2::Snapshot", props{"public": false})},
	"AWS-EC2-009": {ec2Type("AWS::EC2::Image", props{"public": true}), ec2Type("AWS::EC2::Image", props{"public": false})},
	"AWS-EC2-010": {ec2Type("AWS::EC2::VPC", props{"flow_logs": false}), ec2Type("AWS::EC2::VPC", props{"flow_logs": true})},
	"AWS-ELB-001": {props{model.PropAWSInternetFacing: true, model.PropAWSWebListener: true, "tls_required": false}, props{model.PropAWSInternetFacing: true, model.PropAWSWebListener: true, "tls_required": true}},
	"AWS-ELB-002": {props{model.PropAWSTLSListener: true, "min_tls": 1.0}, props{model.PropAWSTLSListener: true, "min_tls": 1.2}},
	"AWS-RDS-001": {ec2Type("AWS::RDS::DBInstance", props{"internet_exposed": true}), ec2Type("AWS::RDS::DBInstance", props{"internet_exposed": false})},
	"AWS-RDS-002": {ec2Type("AWS::RDS::DBInstance", props{"public_endpoint": true}), ec2Type("AWS::RDS::DBInstance", props{"public_endpoint": false})},
	"AWS-RDS-003": {ec2Type("AWS::RDS::DBCluster", props{"encrypted": false}), ec2Type("AWS::RDS::DBCluster", props{"encrypted": true})},
	"AWS-RDS-004": {props{model.PropAWSClusterMember: false, "backup": false}, props{model.PropAWSClusterMember: false, "backup": true}},
	"AWS-RDS-005": {ec2Type("AWS::RDS::DBSnapshot", props{"public": true}), ec2Type("AWS::RDS::DBSnapshot", props{"public": false})},
	"AWS-LAM-001": {props{"public": true}, props{"public": false}},
	"AWS-LAM-002": {props{model.PropAWSImageFunction: false, model.PropAWSRuntime: "python3.8"}, props{model.PropAWSImageFunction: false, model.PropAWSRuntime: "python3.13"}},
	"AWS-ECS-001": {props{"privileged": true}, props{"privileged": false}},
	"AWS-EKS-001": {props{"internet_exposed": true}, props{"internet_exposed": false}},
	"AWS-EKS-002": {props{"logging": false}, props{"logging": true}},
	"AWS-ECR-001": {props{"public": true}, props{"public": false}},
	"AWS-ECR-002": {props{model.PropAWSScanOnPush: false}, props{model.PropAWSScanOnPush: true}},
	"AWS-SEC-001": {props{"public": true}, props{"public": false}},
	"AWS-SEC-002": {props{"rotation": false}, props{"rotation": true}},
	"AWS-KMS-001": {props{"active": true, model.PropAWSRotatable: true, "rotation": false}, props{"active": true, model.PropAWSRotatable: true, "rotation": true}},
	"AWS-KMS-002": {props{"public": true}, props{"public": false}},
	"AWS-MSG-001": {props{"public": true}, props{"public": false}},
	"AWS-LOG-001": {props{model.PropAWSAuditTrail: false}, props{model.PropAWSAuditTrail: true}},
	"AWS-LOG-002": {props{model.PropAWSAuditTrail: true, "log_validation": false}, props{model.PropAWSAuditTrail: true, "log_validation": true}},
	"AWS-LOG-003": {props{model.PropAWSAuditTrail: true, model.PropAWSAuditEncrypted: false}, props{model.PropAWSAuditTrail: true, model.PropAWSAuditEncrypted: true}},
	"AWS-LOG-004": {props{model.PropAWSConfigRecording: false}, props{model.PropAWSConfigRecording: true}},
	"AWS-LOG-005": {props{model.PropAWSAuditLogBucket: true, "logging": false}, props{model.PropAWSAuditLogBucket: true, "logging": true}},
	"AWS-LOG-006": {props{model.PropAWSThreatDetection: false}, props{model.PropAWSThreatDetection: true}},
	"AWS-AI-001":  {ec2Type("AWS::SageMaker::NotebookInstance", props{model.PropAWSDirectInternet: true}), ec2Type("AWS::SageMaker::NotebookInstance", props{model.PropAWSDirectInternet: false})},
	"AWS-AI-002":  {ec2Type("AWS::Bedrock::ModelInvocationLogging", props{model.PropAWSModelLogging: false}), ec2Type("AWS::Bedrock::ModelInvocationLogging", props{model.PropAWSModelLogging: true})},
	"AWS-AI-003":  {ec2Type("AWS::Bedrock::Agent", props{model.PropAWSGuardrail: false}), ec2Type("AWS::Bedrock::Agent", props{model.PropAWSGuardrail: true})},
}

func awsRules(t *testing.T) []rules.PostureRule {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(set.Posture, func(r rules.PostureRule) bool { return r.Provider != model.SourceAWS })
}

func TestEveryRuleFailsPassesAndIsUnknown(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	all := awsRules(t)
	if len(all) != len(ruleCases) {
		t.Errorf("%d rules and %d cases", len(all), len(ruleCases))
	}
	for _, r := range all {
		c, ok := ruleCases[r.ID]
		if !ok {
			t.Errorf("%s has no case", r.ID)
			continue
		}
		judge := func(p props) graph.Verdict {
			if err := model.CheckProperties(p); err != nil {
				t.Fatalf("%s: %v", r.ID, err)
			}
			v, _ := graph.JudgePosture(&r, model.Node{Type: r.Resource, Properties: p}, now)
			return v
		}
		if v := judge(c.fails); v != graph.Fails {
			t.Errorf("%s: the failing resource is judged %v", r.ID, v)
		}
		if v := judge(c.passes); v != graph.Passes {
			t.Errorf("%s: the passing resource is judged %v", r.ID, v)
		}
		// Without what is asked about, but still a resource the rule is for.
		unknown := props{}
		for name, v := range c.fails {
			unknown[name] = v
		}
		for _, name := range rules.PropertiesOf(r.Where) {
			delete(unknown, name)
		}
		if v := judge(unknown); v != graph.NotJudged {
			t.Errorf("%s: the unread resource is judged %v", r.ID, v)
		}
		if r.Fix == "" || r.Title == "" {
			t.Errorf("%s has no fix or title", r.ID)
		}
	}
}
