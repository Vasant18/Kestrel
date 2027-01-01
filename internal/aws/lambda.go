package aws

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

// Since October 2025 a new function URL needs lambda:InvokeFunction as well as
// lambda:InvokeFunctionUrl. The day in that month is not stated, and whether
// older addresses still work without it is not confirmed.
var bothNeeded = time.Date(2025, time.November, 1, 0, 0, 0, 0, time.UTC)

var aliasName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type functionURL struct {
	ARN     string `json:"FunctionArn"`
	Auth    string `json:"AuthType"`
	Created string `json:"CreationTime"`
}

// qualifier is the alias the address belongs to, or "" for the function.
func (u functionURL) qualifier() string {
	if parts := strings.Split(u.ARN, ":"); len(parts) == 8 {
		return parts[7]
	}
	return ""
}

type function struct {
	FunctionName, FunctionArn, Runtime, Role, PackageType string
	Environment                                           *struct {
		Variables map[string]string
		Error     *struct{ ErrorCode string }
	}

	variables []string
	urls      []functionURL
	urlsRead  bool
	aliases   bool              // the list of aliases was read
	policies  map[string]string // by qualifier, "" for the function itself
	unread    map[string]bool   // qualifiers whose policy could not be read
}

// readFunction reads the addresses of a function, its aliases, and the policy
// of the function and of each alias.
func (s *scan) readFunction(ctx context.Context, region string, f function) function {
	type urlPage struct {
		FunctionUrlConfigs []functionURL
		NextMarker         string
	}
	err := restPages(ctx, s, region, "lambda:ListFunctionUrlConfigs", []string{f.FunctionName}, "Marker", "MaxItems", "50", func(p *urlPage) string {
		f.urls = append(f.urls, p.FunctionUrlConfigs...)
		return p.NextMarker
	})
	if fetch.CodeOf(err) == "ResourceNotFoundException" {
		err = nil
	}
	s.fail("lambda:ListFunctionUrlConfigs", "functions", f.FunctionName, err)
	f.urlsRead = err == nil

	type aliasPage struct {
		Aliases    []struct{ Name string }
		NextMarker string
	}
	qualifiers := map[string]bool{"": true}
	err = restPages(ctx, s, region, "lambda:ListAliases", []string{f.FunctionName}, "Marker", "MaxItems", "50", func(p *aliasPage) string {
		for _, a := range p.Aliases {
			qualifiers[a.Name] = true
		}
		return p.NextMarker
	})
	s.fail("lambda:ListAliases", "functions", f.FunctionName, err)
	f.aliases = err == nil
	for _, u := range f.urls {
		qualifiers[u.qualifier()] = true
	}

	f.policies, f.unread = map[string]string{}, map[string]bool{}
	for _, q := range slices.Sorted(maps.Keys(qualifiers)) {
		if q != "" && !aliasName.MatchString(q) {
			continue
		}
		query, name := url.Values{}, f.FunctionName
		if q != "" {
			query.Set("Qualifier", q)
			name += ":" + q
		}
		var out struct{ Policy string }
		err := s.client.json(ctx, request{op: "lambda:GetPolicy", region: region, args: []string{f.FunctionName}, query: query}, &out)
		switch {
		// Without a resource policy the answer is that it is not found.
		case fetch.CodeOf(err) == "ResourceNotFoundException":
		case err != nil:
			s.fail("lambda:GetPolicy", "functions", name, err)
			f.unread[q] = true
		default:
			f.policies[q] = out.Policy
		}
	}
	return f
}

func (s *scan) readLambda(ctx context.Context, region string) apply {
	var found []function
	type listPage struct {
		Functions  []function
		NextMarker string
	}
	err := restPages(ctx, s, region, "lambda:ListFunctions", nil, "Marker", "MaxItems", "50", func(p *listPage) string {
		found = append(found, p.Functions...)
		return p.NextMarker
	})
	s.fail("lambda:ListFunctions", "regions", region, err)
	for i := range found {
		if env := found[i].Environment; env != nil {
			if env.Error != nil {
				s.gaps.Add("reading the variables of a function", "functions", found[i].FunctionName,
					errors.New("Lambda could not give them: "+model.Short(env.Error.ErrorCode, 64)))
			}
			for name, value := range env.Variables {
				found[i].variables = append(found[i].variables, name+"="+value)
			}
			slices.Sort(found[i].variables)
			env.Variables = nil
		}
	}
	found = gather(ctx, found, func(ctx context.Context, f function) function { return s.readFunction(ctx, region, f) })
	return func() {
		for _, f := range found {
			if strings.HasPrefix(f.FunctionArn, "arn:") {
				s.addFunction(region, f)
			}
		}
	}
}

// degree is no, maybe or yes, in that order.
type degree int

const (
	no degree = iota
	maybe
	yes
)

// openCalls is what the statements of one policy let anyone do, for an address
// of one kind of sign-in.
type openCalls struct {
	address  degree // lambda:InvokeFunctionUrl on such an address
	through  degree // lambda:InvokeFunction for a call that comes through an address
	directly degree // lambda:InvokeFunction for any call
	bound    bool   // a statement is only good together with an address
	other    bool   // everyone may do something that is not invoking
}

// conditionValues are the values a condition compares a key with, and whether
// the policy has conditions on anything else.
func conditionValues(st rawStatement) (authType, viaURL []string, other bool) {
	for operator, keys := range st.Condition {
		for key, raw := range keys {
			values := oneOrMany(raw)
			var flag bool
			if values == nil && json.Unmarshal(raw, &flag) == nil {
				values = []string{strconv.FormatBool(flag)}
			}
			switch {
			case strings.EqualFold(key, "lambda:FunctionUrlAuthType") && operator == "StringEquals":
				authType = values
			case strings.EqualFold(key, "lambda:InvokedViaFunctionUrl") && operator == "Bool":
				viaURL = values
			default:
				other = true
			}
		}
	}
	return authType, viaURL, other
}

func holds(values []string, want string) bool {
	return values == nil || slices.ContainsFunc(values, func(v string) bool { return strings.EqualFold(v, want) })
}

// openToAll reads the statements that name every principal. auth is the kind of
// address that is asked about, "NONE" or "AWS_IAM".
func openToAll(list []rawStatement, auth string) openCalls {
	var out openCalls
	for _, st := range list {
		if st.Effect != "Allow" {
			continue
		}
		if _, everyone := principals(st.Principal, "AWS"); !everyone {
			continue
		}
		actions := oneOrMany(st.Action)
		address := matchesAction(actions, []string{"lambda:InvokeFunctionUrl"})
		invoke := matchesAction(actions, []string{"lambda:InvokeFunction"})
		if !address && !invoke {
			out.other = true
			continue
		}
		authType, viaURL, other := conditionValues(st)
		grants := yes
		if other {
			grants = maybe
		}
		// A call through an address of the kind.
		atAddress := holds(authType, auth) && holds(viaURL, "true")
		if address && atAddress {
			out.address = max(out.address, grants)
		}
		if invoke && atAddress {
			out.through = max(out.through, grants)
		}
		// A call of the API has neither of the two keys.
		if invoke && authType == nil && (viaURL == nil || holds(viaURL, "false")) {
			out.directly = max(out.directly, grants)
		}
		if !invoke || authType != nil || viaURL != nil && !holds(viaURL, "false") {
			out.bound = true
		}
	}
	return out
}

const (
	reasonOpen       = "its function URL needs no authentication and its policy lets anyone call it"
	reasonCondition  = "its function URL needs no authentication and its policy lets anyone call it under a condition"
	reasonRefused    = "its function URL needs no authentication, but its policy does not let everyone call it"
	reasonNoInvoke   = "its function URL needs no authentication, but its policy does not give everyone lambda:InvokeFunction, so calls are refused"
	reasonOld        = "its function URL needs no authentication and is older than November 2025; whether it is let in without lambda:InvokeFunction for everyone is not known"
	reasonUnread     = "its function URL needs no authentication and its policy could not be read"
	reasonSigned     = "its function URL needs a signed request"
	reasonAnyAccount = "its function URL needs a signed request, and its policy lets any AWS account make one"
	reasonNoURL      = "it has no function URL; other ways in, such as an API gateway, are not read"
	reasonURLsUnread = "its function URLs could not be read"
)

// through judges whether anyone can call through one address: without
// authentication, or signed with any AWS credentials.
func through(u functionURL, calls openCalls, unread bool) (degree, string) {
	created, dated := parseTime(u.Created)
	switch {
	case unread:
		return maybe, reasonUnread
	case calls.address == no:
		return no, reasonRefused
	case calls.through == no && dated && !created.Before(bothNeeded):
		return no, reasonNoInvoke
	case calls.through == no:
		return maybe, reasonOld
	case calls.address == maybe || calls.through == maybe:
		return maybe, reasonCondition
	}
	return yes, reasonOpen
}

// verdict is who can call a function from outside, by its addresses and by the
// API.
type verdict struct {
	exposed  degree // through an address, without authentication
	reason   string
	auth     string // "none" or "aws_iam", "" without an address
	signed   degree // through an address that any AWS account can sign for
	directly degree // by the API, with any AWS credentials
	calls    openCalls
}

func judgeFunction(f function, policies map[string][]rawStatement) verdict {
	v := verdict{exposed: no, reason: reasonNoURL}
	signedGranted := no
	for _, list := range policies {
		signedGranted = max(signedGranted, openToAll(list, "AWS_IAM").address)
		calls := openToAll(list, "NONE")
		v.calls.address = max(v.calls.address, calls.address)
		v.calls.bound = v.calls.bound || calls.bound
		v.calls.other = v.calls.other || calls.other
		v.directly = max(v.directly, calls.directly)
	}
	if len(f.unread) > 0 || !f.aliases {
		v.directly = max(v.directly, maybe)
	}
	for _, u := range f.urls {
		q := u.qualifier()
		if !strings.EqualFold(u.Auth, "NONE") {
			if v.auth == "" {
				v.auth, v.reason = strings.ToLower(model.Short(u.Auth, 32)), reasonSigned
			}
			if strings.EqualFold(u.Auth, "AWS_IAM") {
				got, _ := through(u, openToAll(policies[q], "AWS_IAM"), f.unread[q])
				v.signed = max(v.signed, got)
				if got == yes && v.auth != "none" {
					v.reason = reasonAnyAccount
				}
			}
			continue
		}
		got, reason := through(u, openToAll(policies[q], "NONE"), f.unread[q])
		if v.auth != "none" || got > v.exposed {
			v.reason = reason
		}
		v.auth, v.exposed = "none", max(v.exposed, got)
	}
	// Addresses that were not listed matter only if a policy would let anyone
	// call through one.
	if !f.urlsRead && v.exposed != yes {
		v.reason = reasonURLsUnread
		if v.calls.address != no || len(f.unread) > 0 {
			v.exposed = maybe
		}
		if signedGranted != no && v.signed != yes {
			v.signed = maybe
		}
	}
	return v
}

func (s *scan) addFunction(region string, f function) {
	p := map[string]any{}
	if f.Runtime != "" {
		p[model.PropAWSRuntime] = model.Short(f.Runtime, 64)
	}
	switch {
	case f.PackageType != "":
		p[model.PropAWSImageFunction] = f.PackageType == "Image"
	case f.Runtime != "":
		p[model.PropAWSImageFunction] = false
	}

	policies := map[string][]rawStatement{}
	for q, text := range f.policies {
		list, ok := statements(text)
		if !ok {
			f.unread[q] = true
			s.gaps.Add("understanding a policy", "functions", f.FunctionName, errors.New("it has a form that is not known"))
			continue
		}
		policies[q] = list
	}
	v := judgeFunction(f, policies)
	p[model.PropExposureReason] = v.reason
	if f.urlsRead {
		p[model.PropPublicEndpoint] = len(f.urls) > 0
	}
	if v.auth != "" {
		p[model.PropAWSURLAuth] = v.auth
	}
	switch v.exposed {
	case yes:
		p[model.PropExposed], p[model.PropOpenPorts] = true, []string{"tcp/443"}
	case no:
		p[model.PropExposed], p[model.PropOpenPorts] = false, []string{}
	}

	id := nodeID(model.NodeFunction, f.FunctionArn)
	// Whether anyone can invoke it. Statements that are good only together with
	// an address are judged here, with the addresses; the rest is left to the
	// evaluation of the policy.
	switch {
	case v.exposed == yes || v.signed == yes || v.directly == yes:
		p[model.PropPublic] = true
	case v.exposed == maybe || v.signed == maybe || len(f.unread) > 0 || !f.aliases || v.directly == maybe && v.calls.bound:
		s.unknown[id+" "+model.PropPublic] = true
	case v.directly == no && !v.calls.other:
		p[model.PropPublic] = false
	}

	s.node(model.NodeFunction, f.FunctionArn, f.FunctionName, region, "AWS::Lambda::Function", p)
	if v.exposed == yes {
		s.expose(id, []string{"tcp/443"})
	}
	s.runsAs(id, f.Role)
	workload.AddSecrets(s.b, id, id, f.variables)
	s.attach(policy.Resource{Node: id, ARN: f.FunctionArn, Account: s.account, Type: model.NodeFunction, Unread: len(f.unread) > 0,
		FunctionURL: addressAuth(f)}, joinPolicies(f.policies), "functions", f.FunctionName)
}

// addressAuth is the kind of sign-in of the function's addresses, "" when it has
// none. It is nil when they were not read, or differ between aliases: their
// statements are all in one document, which can name one kind only.
func addressAuth(f function) *string {
	if !f.urlsRead {
		return nil
	}
	auth := ""
	for i, u := range f.urls {
		kind := strings.ToUpper(u.Auth)
		if i > 0 && kind != auth {
			return nil
		}
		auth = kind
	}
	return &auth
}

// joinPolicies puts the statements of a function and of its aliases into one
// document. Each only allows, so together they say who any of them lets in.
func joinPolicies(policies map[string]string) string {
	var all []json.RawMessage
	for _, q := range slices.Sorted(maps.Keys(policies)) {
		var d struct{ Statement []json.RawMessage }
		if parseJSON(policies[q], &d) != nil {
			return policies[q] // in a form that the evaluation reports
		}
		all = append(all, d.Statement...)
	}
	if all == nil {
		return ""
	}
	out, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": all})
	if err != nil {
		return ""
	}
	return string(out)
}
