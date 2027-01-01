package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Roles that code, devices or people outside AWS's own machinery can use.
func TestRolesHeldOutsideAWS(t *testing.T) {
	res := resource(t, bucket, nil)
	held := func(services ...string) string {
		var trust []string
		for _, name := range services {
			trust = append(trust, trustStmt(service(name+".amazonaws.com")))
		}
		r := role(t, app, trust, allow("s3:GetObject", "*"))
		return edge(run([]Identity{r}, res), r.Node, model.EdgeCanRead, res.Node)
	}
	for _, name := range []string{
		"rolesanywhere", "airflow", "airflow-env", "credentials.iot", "greengrass", "transfer", "amplify", "appstream",
		"appsync", "apigateway", "redshift", "rds", "quicksight", "bedrock", "synthetics", "codepipeline", "emr-containers",
		"codecatalyst-runner", "some-new-service",
	} {
		if g := held(name); g != "yes" {
			t.Errorf("%s: read %s", name, g)
		}
	}
	for _, name := range []string{
		"backup", "config", "cloudtrail", "monitoring.rds", "elasticloadbalancing", "autoscaling", "application-autoscaling",
		"access-analyzer", "guardduty", "support", "trustedadvisor", "organizations", "logs", "delivery.logs", "vpc-flow-logs",
	} {
		if g := held(name); g != "no" {
			t.Errorf("%s: read %s", name, g)
		}
	}
	if g := held("config", "lambda"); g != "yes" {
		t.Errorf("one of two hands it to code: %s", g)
	}
}

func TestMoreEscalations(t *testing.T) {
	strong := func(svc string) Identity {
		return role(t, app, s(trustStmt(service(svc+".amazonaws.com"))), allow("*", "*"))
	}
	federatedRole := role(t, app, s(web("cognito-identity.amazonaws.com", `"Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"p"}}`)), allow("*", "*"))
	cases := []struct {
		actions string
		target  Identity
		method  string
	}{
		{"lambda:UpdateFunctionConfiguration", strong("lambda"), "lambda:UpdateFunctionConfiguration"},
		{"cloudformation:CreateChangeSet cloudformation:ExecuteChangeSet", strong("cloudformation"), "cloudformation:CreateChangeSet+cloudformation:ExecuteChangeSet"},
		{"codebuild:StartBuildBatch", strong("codebuild"), "codebuild:StartBuildBatch"},
		{"ecs:ExecuteCommand", strong("ecs-tasks"), "ecs:ExecuteCommand"},
		{"ec2:CreateLaunchTemplateVersion ec2:ModifyLaunchTemplate", strong("ec2"), "ec2:CreateLaunchTemplateVersion+ec2:ModifyLaunchTemplate"},
		{"codedeploy:CreateDeployment codedeploy:RegisterApplicationRevision", strong("ec2"), "codedeploy:CreateDeployment+codedeploy:RegisterApplicationRevision"},
		{"sagemaker:UpdateNotebookInstanceLifecycleConfig", strong("sagemaker"), "sagemaker:UpdateNotebookInstanceLifecycleConfig"},
		{"sagemaker:CreateNotebookInstanceLifecycleConfig sagemaker:StopNotebookInstance sagemaker:UpdateNotebookInstance sagemaker:StartNotebookInstance", strong("sagemaker"),
			"sagemaker:CreateNotebookInstanceLifecycleConfig+sagemaker:StopNotebookInstance+sagemaker:UpdateNotebookInstance+sagemaker:StartNotebookInstance"},
		{"apprunner:UpdateService", strong("tasks.apprunner"), "apprunner:UpdateService"},
		{"batch:SubmitJob", strong("ecs-tasks"), "batch:SubmitJob"},
		{"states:UpdateStateMachine states:StartExecution", strong("states"), "states:UpdateStateMachine+states:StartExecution"},
		{"bedrock-agentcore:StartCodeInterpreterSession bedrock-agentcore:InvokeCodeInterpreter", strong("bedrock-agentcore"),
			"bedrock-agentcore:StartCodeInterpreterSession+bedrock-agentcore:InvokeCodeInterpreter"},
		{"bedrock-agentcore:InvokeAgentRuntimeCommand", strong("bedrock-agentcore"), "bedrock-agentcore:InvokeAgentRuntimeCommand"},
		{"bedrock-agentcore:StartBrowserSession bedrock-agentcore:ConnectBrowserAutomationStream", strong("bedrock-agentcore"),
			"bedrock-agentcore:StartBrowserSession+bedrock-agentcore:ConnectBrowserAutomationStream"},

		{"iam:PassRole cloudformation:UpdateStackSet", strong("cloudformation"), "iam:PassRole+cloudformation:UpdateStackSet"},
		{"iam:PassRole glue:UpdateJob glue:StartJobRun", strong("glue"), "iam:PassRole+glue:UpdateJob+glue:StartJobRun"},
		{"iam:PassRole glue:CreateSession glue:RunStatement", strong("glue"), "iam:PassRole+glue:CreateSession+glue:RunStatement"},
		{"iam:PassRole batch:RegisterJobDefinition batch:SubmitJob", strong("ecs-tasks"), "iam:PassRole+batch:RegisterJobDefinition+batch:SubmitJob"},
		{"iam:PassRole braket:CreateJob", strong("braket"), "iam:PassRole+braket:CreateJob"},
		{"iam:PassRole elasticmapreduce:RunJobFlow", strong("ec2"), "iam:PassRole+elasticmapreduce:RunJobFlow"},
		{"iam:PassRole emr-serverless:CreateApplication emr-serverless:StartJobRun", strong("emr-serverless"), "iam:PassRole+emr-serverless:CreateApplication+emr-serverless:StartJobRun"},
		{"iam:PassRole gamelift:CreateBuild gamelift:CreateFleet", strong("gamelift"), "iam:PassRole+gamelift:CreateBuild+gamelift:CreateFleet"},
		{"iam:PassRole imagebuilder:CreateComponent imagebuilder:CreateImageRecipe imagebuilder:CreateInfrastructureConfiguration imagebuilder:CreateImage", strong("ec2"),
			"iam:PassRole+imagebuilder:CreateComponent+imagebuilder:CreateImageRecipe+imagebuilder:CreateInfrastructureConfiguration+imagebuilder:CreateImage"},
		{"iam:PassRole kinesisanalytics:CreateApplication kinesisanalytics:StartApplication", strong("kinesisanalytics"), "iam:PassRole+kinesisanalytics:CreateApplication+kinesisanalytics:StartApplication"},
		{"iam:PassRole omics:CreateWorkflow omics:StartRun", strong("omics"), "iam:PassRole+omics:CreateWorkflow+omics:StartRun"},
		{"iam:PassRole cognito-identity:SetIdentityPoolRoles", federatedRole, "iam:PassRole+cognito-identity:SetIdentityPoolRoles"},
		{"iam:PassRole bedrock-agentcore:CreateAgentRuntime bedrock-agentcore:CreateAgentRuntimeEndpoint bedrock-agentcore:CreateWorkloadIdentity bedrock-agentcore:InvokeAgentRuntimeCommand",
			strong("bedrock-agentcore"), "iam:PassRole+bedrock-agentcore:CreateAgentRuntime+bedrock-agentcore:CreateAgentRuntimeEndpoint+bedrock-agentcore:CreateWorkloadIdentity+bedrock-agentcore:InvokeAgentRuntimeCommand"},
	}
	for _, c := range cases {
		id := identity(t, alice, allow(c.actions, "*"))
		got := run([]Identity{id, c.target})
		if m := model.Strings(got.Properties[id.Node], model.PropEscalation); !slices.Contains(m, c.method) {
			t.Errorf("%s: methods %v", c.method, m)
		}
	}
}

func TestDroppingABoundary(t *testing.T) {
	cases := []struct {
		name      string
		who       string
		identity  []string
		boundary  []string
		escalates string
		method    string
	}{
		{"delete one's own", alice, s(allow("*", "*")), s(allow("s3:GetObject iam:DeleteUserPermissionsBoundary", "*")), "true", "iam:DeleteUserPermissionsBoundary"},
		{"replace one's own", alice, s(allow("*", "*")), s(allow("iam:PutUserPermissionsBoundary", "*")), "true", "iam:PutUserPermissionsBoundary"},
		{"a role deletes its own", app, s(allow("*", "*")), s(allow("iam:DeleteRolePermissionsBoundary", "*")), "true", "iam:DeleteRolePermissionsBoundary"},
		{"a role replaces its own", app, s(allow("*", "*")), s(allow("iam:PutRolePermissionsBoundary", "*")), "true", "iam:PutRolePermissionsBoundary"},
		{"no boundary to remove", alice, s(allow("iam:DeleteUserPermissionsBoundary iam:PutUserPermissionsBoundary", "*")), nil, "false", ""},
		{"nothing behind the boundary", alice, s(allow("s3:GetObject iam:DeleteUserPermissionsBoundary", "*")), s(allow("*", "*")), "false", ""},
		{"the boundary does not let it", alice, s(allow("*", "*")), s(allow("s3:*", "*")), "false", ""},
		{"a user can not drop a role's", alice, s(allow("*", "*")), s(allow("iam:DeleteRolePermissionsBoundary", "*")), "false", ""},
	}
	for _, c := range cases {
		id := identity(t, c.who, c.identity...)
		id.Boundary = docPtr(t, c.boundary)
		got := run([]Identity{id})
		if g := flag(got, id.Node, model.PropEscalates); g != c.escalates {
			t.Errorf("%s: escalates %s, want %s", c.name, g, c.escalates)
		}
		if c.method != "" && !slices.Contains(model.Strings(got.Properties[id.Node], model.PropEscalation), c.method) {
			t.Errorf("%s: %v", c.name, got.Properties[id.Node])
		}
	}
}

// A trust rewritten to name the sender needs no permission to assume.
func TestRewritingATrustIsEnough(t *testing.T) {
	strong := role(t, app, s(trustStmt(service("lambda.amazonaws.com"))), allow("*", "*"))
	weak := role(t, app, s(trustStmt(service("lambda.amazonaws.com"))), allow("logs:PutLogEvents", "*"))
	rewrite := allow("iam:UpdateAssumeRolePolicy", "*")
	cases := []struct {
		name     string
		who      string
		identity []string
		boundary []string
		target   Identity
		methods  []string
	}{
		{"only the rewrite", alice, s(rewrite), nil, strong, []string{"iam:UpdateAssumeRolePolicy"}},
		{"with the permission to assume", alice, s(rewrite, allow("sts:AssumeRole", "*")), nil, strong, []string{"iam:UpdateAssumeRolePolicy+sts:AssumeRole"}},
		{"assuming is denied", alice, s(rewrite, deny("sts:AssumeRole", "*")), nil, strong, nil},
		{"a weak role", alice, s(rewrite), nil, weak, nil},
		{"a user named in a trust is not held by its boundary", alice, s(rewrite), s(allow("iam:*", "*")), strong, []string{"iam:UpdateAssumeRolePolicy"}},
		{"a role is", roleARN, s(rewrite), s(allow("iam:UpdateAssumeRolePolicy", "*")), strong, nil},
	}
	for _, c := range cases {
		id := identity(t, c.who, c.identity...)
		id.Boundary = docPtr(t, c.boundary)
		got := run([]Identity{id, c.target})
		m := model.Strings(got.Properties[id.Node], model.PropEscalation)
		m = slices.DeleteFunc(slices.Clone(m), func(v string) bool { return !strings.HasPrefix(v, "iam:UpdateAssumeRolePolicy") })
		if !slices.Equal(m, c.methods) {
			t.Errorf("%s: %v, want %v", c.name, m, c.methods)
		}
	}
}

func TestTakingOverCodeNeedsAStrongRole(t *testing.T) {
	svc := func(arn, name string, statements ...string) Identity {
		return role(t, arn, s(trustStmt(service(name+".amazonaws.com"))), statements...)
	}
	const second = "arn:aws:iam::111122223333:role/second"
	const third = "arn:aws:iam::111122223333:role/third"
	weak := allow("logs:PutLogEvents", "*")
	admin := allow("*", "*")
	cases := []struct {
		name      string
		actions   string
		roles     []Identity
		escalates string
	}{
		{"a shell on machines with no rights", "ssm:StartSession", []Identity{svc(app, "ec2", weak)}, "false"},
		{"a shell on machines of an administrator", "ssm:StartSession", []Identity{svc(app, "ec2", admin)}, "true"},
		{"a command on machines with no rights", "ssm:SendCommand", []Identity{svc(app, "ec2", weak)}, "false"},
		{"code of a weak function", "lambda:UpdateFunctionCode", []Identity{svc(app, "lambda", weak)}, "false"},
		{"an administrator of another service", "lambda:UpdateFunctionCode", []Identity{svc(app, "lambda", weak), svc(second, "ec2", admin)}, "false"},
		{"the role can give itself more", "ssm:StartSession", []Identity{svc(app, "ec2", allow("iam:CreatePolicyVersion", "*"))}, "true"},
		{"the role can hand a strong role to a service", "ssm:StartSession",
			[]Identity{svc(app, "ec2", allow("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")), svc(second, "lambda", admin)}, "true"},
		{"the role can change code that runs as a strong role", "ssm:StartSession",
			[]Identity{svc(app, "ec2", allow("lambda:UpdateFunctionCode", "*")), svc(second, "lambda", admin)}, "true"},
		{"the role may become an administrator", "ssm:StartSession",
			[]Identity{svc(app, "ec2", allow("sts:AssumeRole", "*")), role(t, second, s(trustStmt(by(rootOfOwn))), admin)}, "true"},
		{"two steps away", "ssm:StartSession", []Identity{
			svc(app, "ec2", allow("lambda:UpdateFunctionCode", "*")),
			svc(second, "lambda", allow("sts:AssumeRole", "*")),
			role(t, third, s(trustStmt(by(second))), admin)}, "true"},
		{"two steps away, the far one judged last", "ssm:StartSession", []Identity{
			svc("arn:aws:iam::111122223333:role/a-first", "ec2", allow("lambda:UpdateFunctionCode", "*")),
			svc("arn:aws:iam::111122223333:role/z-middle", "lambda", allow("sts:AssumeRole", "*")),
			role(t, "arn:aws:iam::111122223333:role/zz-last", s(trustStmt(by("arn:aws:iam::111122223333:role/z-middle"))), admin)}, "true"},
		{"a circle of weak roles", "ssm:StartSession", []Identity{
			svc(app, "ec2", allow("lambda:UpdateFunctionCode", "*")),
			svc(second, "lambda", allow("ssm:StartSession", "*"))}, "false"},
	}
	for _, c := range cases {
		id := identity(t, alice, allow(c.actions, "*"))
		got := run(append([]Identity{id}, c.roles...))
		if g := flag(got, id.Node, model.PropEscalates); g != c.escalates {
			t.Errorf("%s: escalates %s, want %s (%v)", c.name, g, c.escalates,
				strings.Join(model.Strings(got.Properties[id.Node], model.PropEscalation), " "))
		}
	}
}
