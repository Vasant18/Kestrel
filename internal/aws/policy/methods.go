package policy

import "github.com/Vasant18/Kestrel/internal/model"

// The ways to more rights are those of published lists: Rhino Security Labs'
// methods and the AWS paths of pathfinding.cloud.
//
// https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
// https://github.com/DataDog/pathfinding.cloud/tree/main/data/paths/aws

// method is one known way to more rights. Every permission of it is needed.
type method struct {
	actions []string
	// on is what the permissions are asked for: a kind of IAM resource other
	// than the sender ("user", "policy", "group"), the sender itself ("self"),
	// or a set of ARNs with %p for the partition and %a for the account.
	on   string
	kind string // the only identity kind it works for, or ""
	// runs names the service whose code the method takes over; it is worth
	// nothing where no powerful role trusts that service.
	runs string
	// unbinds removes or replaces the sender's permissions boundary.
	unbinds bool
}

const (
	onFunction = "arn:%p:lambda:*:%a:function:*"
	onInstance = "arn:%p:ec2:*:%a:instance/*"
)

var methods = []method{
	{actions: []string{"iam:CreatePolicyVersion"}, on: "policy"},
	{actions: []string{"iam:SetDefaultPolicyVersion"}, on: "policy"},
	{actions: []string{"iam:CreateAccessKey"}, on: "user"},
	{actions: []string{"iam:CreateLoginProfile"}, on: "user"},
	{actions: []string{"iam:UpdateLoginProfile"}, on: "user"},
	{actions: []string{"iam:AttachUserPolicy"}, on: "self", kind: model.IdentityUser},
	{actions: []string{"iam:PutUserPolicy"}, on: "self", kind: model.IdentityUser},
	{actions: []string{"iam:AttachRolePolicy"}, on: "self", kind: model.IdentityRole},
	{actions: []string{"iam:PutRolePolicy"}, on: "self", kind: model.IdentityRole},
	{actions: []string{"iam:AttachGroupPolicy"}, on: "group", kind: model.IdentityUser},
	{actions: []string{"iam:PutGroupPolicy"}, on: "group", kind: model.IdentityUser},
	{actions: []string{"iam:AttachGroupPolicy"}, on: "self", kind: model.IdentityGroup},
	{actions: []string{"iam:PutGroupPolicy"}, on: "self", kind: model.IdentityGroup},
	{actions: []string{"iam:AddUserToGroup"}, on: "group", kind: model.IdentityUser},
	{actions: []string{"iam:DeleteUserPermissionsBoundary"}, on: "self", kind: model.IdentityUser, unbinds: true},
	{actions: []string{"iam:PutUserPermissionsBoundary"}, on: "self", kind: model.IdentityUser, unbinds: true},
	{actions: []string{"iam:DeleteRolePermissionsBoundary"}, on: "self", kind: model.IdentityRole, unbinds: true},
	{actions: []string{"iam:PutRolePermissionsBoundary"}, on: "self", kind: model.IdentityRole, unbinds: true},

	{actions: []string{"lambda:UpdateFunctionCode"}, on: onFunction, runs: "lambda"},
	{actions: []string{"ssm:SendCommand"}, on: onInstance, runs: "ec2"},
	{actions: []string{"ssm:StartSession"}, on: onInstance, runs: "ec2"},
	{actions: []string{"ec2-instance-connect:SendSSHPublicKey"}, on: onInstance, runs: "ec2"},
	{actions: []string{"ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"}, on: onInstance, runs: "ec2"},
	{actions: []string{"cloudformation:UpdateStack"}, on: "*", runs: "cloudformation"},
	{actions: []string{"codebuild:StartBuild"}, on: "*", runs: "codebuild"},
	{actions: []string{"glue:UpdateDevEndpoint"}, on: "*", runs: "glue"},
	{actions: []string{"sagemaker:CreatePresignedNotebookInstanceUrl"}, on: "*", runs: "sagemaker"},
	{actions: []string{"lambda:UpdateFunctionConfiguration"}, on: onFunction, runs: "lambda"}, // a layer runs with the code
	{actions: []string{"ecs:ExecuteCommand"}, on: "*", runs: "ecs-tasks"},
	{actions: []string{"ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"}, on: "*", runs: "ec2"},
	{actions: []string{"codedeploy:CreateDeployment", "codedeploy:RegisterApplicationRevision"}, on: "*", runs: "ec2"},
	{actions: []string{"cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"}, on: "*", runs: "cloudformation"},
	{actions: []string{"codebuild:StartBuildBatch"}, on: "*", runs: "codebuild"},
	{actions: []string{"sagemaker:UpdateNotebookInstanceLifecycleConfig"}, on: "*", runs: "sagemaker"},
	{actions: []string{"sagemaker:CreateNotebookInstanceLifecycleConfig", "sagemaker:StopNotebookInstance",
		"sagemaker:UpdateNotebookInstance", "sagemaker:StartNotebookInstance"}, on: "*", runs: "sagemaker"},
	{actions: []string{"apprunner:UpdateService"}, on: "*", runs: "tasks.apprunner"},
	{actions: []string{"batch:SubmitJob"}, on: "*", runs: "ecs-tasks"},
	{actions: []string{"states:UpdateStateMachine", "states:StartExecution"}, on: "*", runs: "states"},
	{actions: []string{"bedrock-agentcore:StartCodeInterpreterSession", "bedrock-agentcore:InvokeCodeInterpreter"}, on: "*", runs: "bedrock-agentcore"},
	{actions: []string{"bedrock-agentcore:InvokeAgentRuntimeCommand"}, on: "*", runs: "bedrock-agentcore"},
	{actions: []string{"bedrock-agentcore:InvokeAgentRuntimeCommandShell"}, on: "*", runs: "bedrock-agentcore"},
	{actions: []string{"bedrock-agentcore:StartBrowserSession", "bedrock-agentcore:ConnectBrowserAutomationStream"}, on: "*", runs: "bedrock-agentcore"},
}

// The service that hands the roles of an identity pool to its users.
const cognitoPool = "cognito-identity"

// launch is a service that runs code under a role handed to it, and what starts
// that code.
type launch struct {
	service string // the service principal without .amazonaws.com
	actions []string
}

var launches = []launch{
	{"lambda", []string{"lambda:CreateFunction", "lambda:InvokeFunction"}},
	{"lambda", []string{"lambda:CreateFunction", "lambda:CreateEventSourceMapping"}},
	{"lambda", []string{"lambda:CreateFunction", "lambda:AddPermission"}},
	{"ec2", []string{"ec2:RunInstances"}},
	{"ec2", []string{"ec2:RequestSpotInstances"}},
	{"ecs-tasks", []string{"ecs:RunTask"}},
	{"ecs-tasks", []string{"ecs:StartTask"}},
	{"ecs-tasks", []string{"ecs:RegisterTaskDefinition", "ecs:CreateService"}},
	{"glue", []string{"glue:CreateDevEndpoint"}},
	{"glue", []string{"glue:CreateJob", "glue:StartJobRun"}},
	{"glue", []string{"glue:CreateJob", "glue:CreateTrigger"}},
	{"cloudformation", []string{"cloudformation:CreateStack"}},
	{"cloudformation", []string{"cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"}},
	{"datapipeline", []string{"datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"}},
	{"codebuild", []string{"codebuild:CreateProject", "codebuild:StartBuild"}},
	{"codebuild", []string{"codebuild:CreateProject", "codebuild:StartBuildBatch"}},
	{"sagemaker", []string{"sagemaker:CreateNotebookInstance"}},
	{"sagemaker", []string{"sagemaker:CreateTrainingJob"}},
	{"sagemaker", []string{"sagemaker:CreateProcessingJob"}},
	{"states", []string{"states:CreateStateMachine", "states:StartExecution"}},
	{"tasks.apprunner", []string{"apprunner:CreateService"}},
	{"scheduler", []string{"scheduler:CreateSchedule"}},
	{"ssm", []string{"ssm:CreateDocument", "ssm:StartAutomationExecution"}},
	{"bedrock-agentcore", []string{"bedrock-agentcore:CreateCodeInterpreter",
		"bedrock-agentcore:StartCodeInterpreterSession", "bedrock-agentcore:InvokeCodeInterpreter"}},
	{"bedrock-agentcore", []string{"bedrock-agentcore:CreateAgentRuntime", "bedrock-agentcore:CreateAgentRuntimeEndpoint",
		"bedrock-agentcore:CreateWorkloadIdentity", "bedrock-agentcore:InvokeAgentRuntimeCommand"}},
	{"bedrock-agentcore", []string{"bedrock-agentcore:CreateBrowser", "bedrock-agentcore:StartBrowserSession",
		"bedrock-agentcore:ConnectBrowserAutomationStream"}},
	{"cloudformation", []string{"cloudformation:UpdateStackSet"}},
	{"glue", []string{"glue:UpdateJob", "glue:StartJobRun"}},
	{"glue", []string{"glue:UpdateJob", "glue:CreateTrigger"}},
	{"glue", []string{"glue:CreateSession", "glue:RunStatement"}},
	{"ecs-tasks", []string{"batch:RegisterJobDefinition", "batch:SubmitJob"}},
	{"braket", []string{"braket:CreateJob"}},
	{"ec2", []string{"elasticmapreduce:RunJobFlow"}},
	{"emr-serverless", []string{"emr-serverless:CreateApplication", "emr-serverless:StartJobRun"}},
	{"gamelift", []string{"gamelift:CreateBuild", "gamelift:CreateFleet"}},
	{"ec2", []string{"imagebuilder:CreateComponent", "imagebuilder:CreateImageRecipe",
		"imagebuilder:CreateInfrastructureConfiguration", "imagebuilder:CreateImage"}},
	{"kinesisanalytics", []string{"kinesisanalytics:CreateApplication", "kinesisanalytics:StartApplication"}},
	{"omics", []string{"omics:CreateWorkflow", "omics:StartRun"}},
	// The roles of an identity pool are trusted through a web identity, not
	// through a service.
	{cognitoPool, []string{"cognito-identity:SetIdentityPoolRoles"}},
}
