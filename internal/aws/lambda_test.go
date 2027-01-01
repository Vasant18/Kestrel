package aws

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const functionARN = "arn:aws:lambda:us-east-1:111122223333:function:hook"

// statement is one of a function's resource policy, as AddPermission writes it.
func statement(action, condition string) string {
	s := `{"Effect":"Allow","Principal":"*","Action":"` + action + `","Resource":"` + functionARN + `"`
	if condition != "" {
		s += `,"Condition":` + condition
	}
	return s + "}"
}

const (
	noneURL  = `{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}`
	iamURL   = `{"StringEquals":{"lambda:FunctionUrlAuthType":"AWS_IAM"}}`
	viaURL   = `{"Bool":{"lambda:InvokedViaFunctionUrl":"true"}}`
	newStyle = "2026-03-01T00:00:00Z"
	oldStyle = "2025-01-01T00:00:00Z"
)

var (
	byURL      = statement("lambda:InvokeFunctionUrl", noneURL)
	viaAddress = statement("lambda:InvokeFunction", viaURL)
)

func policyAnswer(statements ...string) reply {
	doc, _ := json.Marshal(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	return ok(`{"Policy":` + string(doc) + `}`)
}

func urlAnswer(qualifier, auth, created string) string {
	arn := functionARN
	if qualifier != "" {
		arn += ":" + qualifier
	}
	return `{"FunctionArn":"` + arn + `","AuthType":"` + auth + `","CreationTime":"` + created + `"}`
}

func oneFunction(answers map[string]reply) map[string]reply {
	answers["lambda:ListFunctions@us-east-1"] = ok(`{"Functions":[{"FunctionName":"hook","FunctionArn":"` + functionARN + `","PackageType":"Zip","Runtime":"python3.13"}]}`)
	if _, set := answers["lambda:GetPolicy/hook"]; !set {
		answers["lambda:GetPolicy/hook"] = failure(404, "ResourceNotFoundException")
	}
	return answers
}

const functionNode = "function:aws:" + functionARN

// Who can call a function follows from each address it has and from the policy
// of the function or alias behind that address.
func TestWhoCanCallAFunction(t *testing.T) {
	urls := func(list ...string) reply { return ok(`{"FunctionUrlConfigs":[` + strings.Join(list, ",") + `]}`) }
	aliases := ok(`{"Aliases":[{"Name":"prod"}]}`)
	tests := []struct {
		name            string
		answers         map[string]reply
		exposed, public any // nil: unknown
		reason          string
	}{
		{name: "both permissions", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "NONE", newStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(byURL, viaAddress),
		}, exposed: true, public: true},
		{name: "a new address without lambda:InvokeFunction answers 403", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "NONE", newStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(byURL),
		}, exposed: false, public: false, reason: "lambda:InvokeFunction"},
		{name: "an old address without it is not known", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "NONE", oldStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(byURL),
		}, exposed: nil, public: nil, reason: "not known"},
		{name: "a statement for signed addresses", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "NONE", newStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(statement("lambda:InvokeFunctionUrl", iamURL), viaAddress),
		}, exposed: false, public: false},
		{name: "the address of an alias", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("prod", "NONE", newStyle)),
			"lambda:ListAliases/hook":            aliases,
			"lambda:GetPolicy/hook:prod":         policyAnswer(byURL, viaAddress),
		}, exposed: true, public: true},
		{name: "an alias anyone may invoke", answers: map[string]reply{
			"lambda:ListAliases/hook":    aliases,
			"lambda:GetPolicy/hook:prod": policyAnswer(statement("lambda:InvokeFunction", "")),
		}, exposed: false, public: true},
		{name: "only through an address that is gone", answers: map[string]reply{
			"lambda:GetPolicy/hook": policyAnswer(viaAddress),
		}, exposed: false, public: false},
		{name: "addresses refused", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": failure(403, "AccessDeniedException"),
			"lambda:GetPolicy/hook":              policyAnswer(byURL, viaAddress),
		}, exposed: nil, public: nil},
		{name: "the policy of an alias refused", answers: map[string]reply{
			"lambda:ListAliases/hook":    aliases,
			"lambda:GetPolicy/hook:prod": failure(403, "AccessDeniedException"),
		}, exposed: false, public: nil},
		{name: "nobody", answers: map[string]reply{}, exposed: false, public: false},
		// A signed request can come from any AWS account.
		{name: "a signed address that any account may call", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "AWS_IAM", newStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(statement("lambda:InvokeFunctionUrl", iamURL), viaAddress),
		}, exposed: false, public: true, reason: "any AWS account"},
		{name: "a signed address without lambda:InvokeFunction", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": urls(urlAnswer("", "AWS_IAM", newStyle)),
			"lambda:GetPolicy/hook":              policyAnswer(statement("lambda:InvokeFunctionUrl", iamURL)),
		}, exposed: false, public: false},
		{name: "signed addresses not read", answers: map[string]reply{
			"lambda:ListFunctionUrlConfigs/hook": failure(403, "AccessDeniedException"),
			"lambda:GetPolicy/hook":              policyAnswer(statement("lambda:InvokeFunctionUrl", iamURL), viaAddress),
		}, exposed: false, public: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, scan := scanFake(t, oneFunction(tt.answers))
			expect(t, scan, functionNode, map[string]any{model.PropExposed: tt.exposed, model.PropPublic: tt.public})
			if reason := model.String(find(t, scan, functionNode).Properties, model.PropExposureReason); !strings.Contains(reason, tt.reason) {
				t.Errorf("reason %q", reason)
			}
		})
	}
}

func TestFunctionListsArePaged(t *testing.T) {
	f, _ := scanFake(t, oneFunction(map[string]reply{
		"lambda:ListFunctionUrlConfigs/hook": ok(`{"FunctionUrlConfigs":[],"NextMarker":"more"}`),
		"lambda:ListAliases/hook":            ok(`{"Aliases":[],"NextMarker":"more"}`),
	}))
	for _, op := range []string{"lambda:ListFunctionUrlConfigs", "lambda:ListAliases"} {
		calls := f.asked(op)
		if len(calls) != 2 || calls[1].query.Get("Marker") != "more" {
			t.Errorf("%s: %d calls", op, len(calls))
		}
	}
	for _, p := range []string{"lambda:ListFunctionUrlConfigs", "lambda:ListAliases"} {
		if !strings.Contains(Role(), `"`+p+`"`) {
			t.Errorf("the role lacks %s", p)
		}
	}
}

// The evaluation of the policies is told which kind of address the function has,
// so that a statement left over from an address that is gone counts for nothing.
func TestTheAddressIsGivenToTheEvaluation(t *testing.T) {
	leftOver := policyAnswer(byURL, viaAddress)
	_, scan := scanFake(t, oneFunction(map[string]reply{"lambda:GetPolicy/hook": leftOver}))
	expect(t, scan, functionNode, map[string]any{model.PropPublic: false, model.PropSharedOutside: false})

	// Without the list of addresses it is not known whether the statement counts.
	_, scan = scanFake(t, oneFunction(map[string]reply{"lambda:GetPolicy/hook": leftOver,
		"lambda:ListFunctionUrlConfigs/hook": failure(403, "AccessDeniedException")}))
	expect(t, scan, functionNode, map[string]any{model.PropPublic: nil, model.PropSharedOutside: nil})

	of := func(read bool, auth ...string) *string {
		f := function{urlsRead: read}
		for _, a := range auth {
			f.urls = append(f.urls, functionURL{Auth: a})
		}
		return addressAuth(f)
	}
	for name, tt := range map[string]struct{ got, want *string }{
		"not read": {of(false), nil},
		"none":     {of(true), urlKind("")},
		"one":      {of(true, "NONE", "none"), urlKind("NONE")},
		"signed":   {of(true, "AWS_IAM"), urlKind("AWS_IAM")},
		// Addresses of aliases can differ from each other.
		"mixed": {of(true, "NONE", "AWS_IAM"), nil},
	} {
		if (tt.got == nil) != (tt.want == nil) || tt.got != nil && *tt.got != *tt.want {
			t.Errorf("%s: %v", name, tt.got)
		}
	}
}

func urlKind(s string) *string { return &s }
