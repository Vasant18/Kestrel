package aws

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// A CloudTrail record is at most 256 KiB.
const maxEventRecord = 512 << 10

// cloudTrailRecord is the part of a record that is kept or decides what is. The
// request and response are held only while the record is read.
type cloudTrailRecord struct {
	EventID            string `json:"eventID"`
	EventTime          string `json:"eventTime"`
	EventSource        string `json:"eventSource"`
	EventName          string `json:"eventName"`
	AWSRegion          string `json:"awsRegion"`
	SourceIPAddress    string `json:"sourceIPAddress"`
	UserAgent          string `json:"userAgent"`
	ErrorCode          string `json:"errorCode"`
	ErrorMessage       string `json:"errorMessage"`
	RecipientAccountID string `json:"recipientAccountId"`
	UserIdentity       struct {
		Type           string `json:"type"`
		PrincipalID    string `json:"principalId"`
		ARN            string `json:"arn"`
		AccountID      string `json:"accountId"`
		UserName       string `json:"userName"`
		InvokedBy      string `json:"invokedBy"`
		SessionContext struct {
			SessionIssuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
			Attributes struct {
				MFAAuthenticated any `json:"mfaAuthenticated"`
			} `json:"attributes"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	RequestParameters json.RawMessage `json:"requestParameters"`
	ResponseElements  json.RawMessage `json:"responseElements"`
	AdditionalData    json.RawMessage `json:"additionalEventData"`
	Resources         []struct {
		ARN string `json:"ARN"`
	} `json:"resources"`
}

// The request parameters that name what was acted on, the most telling first.
// No other parameter is read, because a parameter can hold a secret.
var targetParameters = []string{
	"resourceArn", "userName", "roleName", "groupName", "roleArn", "policyArn", "functionName", "bucketName",
	"trailName", "secretId", "keyId", "tableName", "queueUrl", "topicArn", "dBInstanceIdentifier",
	"dBClusterIdentifier", "instanceId", "groupId", "snapshotId", "volumeId", "imageId", "detectorId",
	"logGroupName", "repositoryName", "clusterName", "analyzerName", "configurationRecorderName", "name",
}

// parseEvent reads one CloudTrail record. Its errors say nothing of what is in
// the record.
func parseEvent(raw []byte) (model.ActivityEvent, error) {
	var out model.ActivityEvent
	if len(raw) > maxEventRecord {
		return out, errors.New("aws: the event record is too large")
	}
	var r cloudTrailRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return out, errors.New("aws: the event record can not be read")
	}
	at, err := time.Parse(time.RFC3339, r.EventTime)
	if err != nil || r.EventID == "" || r.EventSource == "" || r.EventName == "" {
		return out, errors.New("aws: the event record has no id, time, source or name")
	}
	who := r.UserIdentity
	out = model.ActivityEvent{
		ID:            model.Short(r.EventID, 128),
		Provider:      model.SourceAWS,
		Region:        model.Short(r.AWSRegion, 32),
		Action:        model.Short(r.EventSource, 128) + ":" + model.Short(r.EventName, 128),
		SourceAddress: model.Short(r.SourceIPAddress, 128),
		UserAgent:     model.Short(r.UserAgent, 300),
		Time:          at.UTC(),
	}
	if account := firstOf(r.RecipientAccountID, who.AccountID); isAccountNumber(account) {
		out.Account = account
	}

	anonymous := who.AccountID == "anonymous" || strings.EqualFold(who.PrincipalID, "Anonymous")
	switch {
	case anonymous:
		out.Actor, out.ActorKind = model.ResourceID(model.NodeIdentity, model.SourceAWS, "*"), model.IdentityEveryone
	case who.Type == "Root":
		out.Actor, out.ActorKind = identityNode(who.ARN), model.IdentityRoot
	case who.Type == "IAMUser":
		out.Actor, out.ActorKind = identityNode(who.ARN), model.IdentityUser
	case who.Type == "AssumedRole":
		// The ARN of a session lacks the path of its role, which the node id
		// has: only the issuer of the session names the role in full.
		out.Actor, out.ActorKind = identityNode(who.SessionContext.SessionIssuer.ARN), model.IdentityRole
	case who.Type == "FederatedUser":
		issuer := who.SessionContext.SessionIssuer.ARN
		out.Actor, out.ActorKind = identityNode(issuer), model.IdentityUser
		if strings.HasSuffix(issuer, ":root") {
			out.ActorKind = model.IdentityRoot
		}
	case who.Type == "AWSService":
		out.ActorKind = model.IdentityService
	case who.Type == "AWSAccount" && isAccountNumber(who.AccountID):
		// A principal of another account, which the record names no further.
		arn := "arn:" + partitionName(r.AWSRegion) + ":iam::" + who.AccountID + ":root"
		out.Actor, out.ActorKind = identityNode(arn), "account"
	case who.Type != "":
		out.ActorKind = model.Short(strings.ToLower(who.Type), 40)
	}
	if out.Actor == "" {
		out.Actor = model.Short(firstOf(who.ARN, who.UserName, who.InvokedBy, who.PrincipalID), 512)
	}
	if who.Type != "" {
		root := who.Type == "Root"
		out.Root, out.Anonymous = &root, &anonymous
	}

	out.Succeeded = succeeded(&r)
	switch text(who.SessionContext.Attributes.MFAAuthenticated) {
	case "true":
		out.MFA = yesNo(true)
	case "false":
		out.MFA = yesNo(false)
	}
	// A sign-in says it in its own field.
	switch member(r.AdditionalData, "MFAUsed") {
	case "Yes":
		out.MFA = yesNo(true)
	case "No":
		out.MFA = yesNo(false)
	}

	for _, resource := range r.Resources {
		if resource.ARN != "" {
			out.Target = model.Short(resource.ARN, 512)
			break
		}
	}
	for _, name := range targetParameters {
		if out.Target != "" {
			break
		}
		if v := member(r.RequestParameters, name); v != "" {
			if name == "bucketName" {
				v = "arn:" + partitionName(r.AWSRegion) + ":s3:::" + v
			}
			out.Target = model.Short(v, 512)
		}
	}
	return out, nil
}

// succeeded reads the outcome. A console sign-in that failed has no error code,
// only its own answer.
func succeeded(r *cloudTrailRecord) *bool {
	if r.ErrorCode != "" || r.ErrorMessage != "" {
		return yesNo(false)
	}
	if r.EventName == "ConsoleLogin" {
		switch member(r.ResponseElements, "ConsoleLogin") {
		case "Success":
			return yesNo(true)
		case "Failure":
			return yesNo(false)
		}
		return nil
	}
	return yesNo(true)
}

// identityNode is the node id of an IAM identity, or "" when the text is not the
// ARN of one.
func identityNode(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(arn) > 2048 || len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !isAccountNumber(parts[4]) ||
		model.Short(arn, len(arn)) != arn {
		return ""
	}
	return model.ResourceID(model.NodeIdentity, model.SourceAWS, arn)
}

func partitionName(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}

func isAccountNumber(s string) bool {
	return len(s) == 12 && strings.Trim(s, "0123456789") == ""
}

// member gives one string member of an object, or "".
func member(object json.RawMessage, name string) string {
	var fields map[string]json.RawMessage
	var value string
	if json.Unmarshal(object, &fields) != nil || json.Unmarshal(fields[name], &value) != nil {
		return ""
	}
	return value
}

func text(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	}
	return ""
}

func yesNo(v bool) *bool { return &v }
