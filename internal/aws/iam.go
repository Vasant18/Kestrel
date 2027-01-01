package aws

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxPrincipals = 20_000 // users or roles whose details are read
	rootRow       = "<root_account>"
)

var errNotListed = errors.New("it is not in the account details")

var keyIDForm = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

// iamTag is how IAM writes a tag; EC2 writes the names in lower case.
type iamTag struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

func iamTags(list []iamTag) []string {
	out := make([]tag, len(list))
	for i, t := range list {
		out[i] = tag(t)
	}
	return tagList(out)
}

type inlinePolicy struct {
	Name     string `xml:"PolicyName"`
	Document string `xml:"PolicyDocument"`
}

type attached struct {
	ARN string `xml:"PolicyArn"`
}

type iamUser struct {
	Name     string         `xml:"UserName"`
	ARN      string         `xml:"Arn"`
	Created  string         `xml:"CreateDate"`
	Inline   []inlinePolicy `xml:"UserPolicyList>member"`
	Groups   []string       `xml:"GroupList>member"`
	Attached []attached     `xml:"AttachedManagedPolicies>member"`
	Boundary string         `xml:"PermissionsBoundary>PermissionsBoundaryArn"`
	Tags     []iamTag       `xml:"Tags>member"`
}

type iamGroup struct {
	Name     string         `xml:"GroupName"`
	ARN      string         `xml:"Arn"`
	Created  string         `xml:"CreateDate"`
	Inline   []inlinePolicy `xml:"GroupPolicyList>member"`
	Attached []attached     `xml:"AttachedManagedPolicies>member"`
}

type iamRole struct {
	Name     string         `xml:"RoleName"`
	ARN      string         `xml:"Arn"`
	Created  string         `xml:"CreateDate"`
	Trust    string         `xml:"AssumeRolePolicyDocument"`
	Inline   []inlinePolicy `xml:"RolePolicyList>member"`
	Attached []attached     `xml:"AttachedManagedPolicies>member"`
	Boundary string         `xml:"PermissionsBoundary>PermissionsBoundaryArn"`
	Profiles []string       `xml:"InstanceProfileList>member>Arn"`
	LastUsed string         `xml:"RoleLastUsed>LastUsedDate"`
	Tags     []iamTag       `xml:"Tags>member"`
}

type managedPolicy struct {
	ARN      string `xml:"Arn"`
	Versions []struct {
		Document string `xml:"Document"`
		Default  bool   `xml:"IsDefaultVersion"`
	} `xml:"PolicyVersionList>member"`
}

type authorization struct {
	users    []iamUser
	groups   []iamGroup
	roles    []iamRole
	policies map[string]string // managed policy ARN to the text of its default version
}

func (s *scan) authorizationDetails(ctx context.Context) (authorization, error) {
	all := authorization{policies: map[string]string{}}
	err := pages(ctx, func(marker string) (string, error) {
		var out struct {
			Users     []iamUser       `xml:"GetAccountAuthorizationDetailsResult>UserDetailList>member"`
			Groups    []iamGroup      `xml:"GetAccountAuthorizationDetailsResult>GroupDetailList>member"`
			Roles     []iamRole       `xml:"GetAccountAuthorizationDetailsResult>RoleDetailList>member"`
			Policies  []managedPolicy `xml:"GetAccountAuthorizationDetailsResult>Policies>member"`
			Truncated bool            `xml:"GetAccountAuthorizationDetailsResult>IsTruncated"`
			Marker    string          `xml:"GetAccountAuthorizationDetailsResult>Marker"`
		}
		form := url.Values{"MaxItems": {"1000"}}
		if marker != "" {
			form.Set("Marker", marker)
		}
		if err := s.client.xml(ctx, request{op: "iam:GetAccountAuthorizationDetails", region: s.region, form: form}, &out); err != nil {
			return "", err
		}
		all.users = append(all.users, out.Users...)
		all.groups = append(all.groups, out.Groups...)
		all.roles = append(all.roles, out.Roles...)
		for _, p := range out.Policies {
			for _, v := range p.Versions {
				if v.Default {
					all.policies[p.ARN] = v.Document
				}
			}
		}
		if !out.Truncated {
			return "", nil
		}
		return out.Marker, nil
	})
	return all, err
}

// credentialRow is what the credential report says about one user.
type credentialRow map[string]string

func (r credentialRow) time(column string) (time.Time, bool) { return parseTime(r[column]) }

// credentialReport asks for a new report, waits for it and reads it. It returns
// the rows by user name.
func (s *scan) credentialReport(ctx context.Context) (map[string]credentialRow, error) {
	const tries = 20
	for try := 0; ; try++ {
		var out struct {
			State string `xml:"GenerateCredentialReportResult>State"`
		}
		if err := s.client.xml(ctx, request{op: "iam:GenerateCredentialReport", region: s.region}, &out); err != nil {
			// A report that was made earlier may still be there.
			s.fail("iam:GenerateCredentialReport", "accounts", s.account, err)
			break
		}
		if out.State == "COMPLETE" {
			break
		}
		if try == tries {
			return nil, errors.New("the credential report was not ready in time")
		}
		if err := s.sleep(ctx, time.Second); err != nil {
			return nil, err
		}
	}
	var out struct {
		Content string `xml:"GetCredentialReportResult>Content"`
	}
	if err := s.client.xml(ctx, request{op: "iam:GetCredentialReport", region: s.region}, &out); err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(out.Content), ""))
	if err != nil {
		return nil, errUnreadable
	}
	reader := csv.NewReader(strings.NewReader(string(data)))
	header, err := reader.Read()
	if err != nil || !slices.Contains(header, "user") {
		return nil, errUnreadable
	}
	rows := map[string]credentialRow{}
	for {
		record, err := reader.Read()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, errUnreadable
		}
		row := credentialRow{}
		for i, name := range header {
			row[name] = record[i]
		}
		rows[row["user"]] = row
	}
}

type accessKey struct {
	ID      string `xml:"AccessKeyId"`
	Status  string `xml:"Status"`
	Created string `xml:"CreateDate"`

	lastUsed string
	used     bool // the answer about the last use was read
}

type userKeys struct {
	keys []accessKey
	err  error
}

func (s *scan) accessKeys(ctx context.Context, user string) userKeys {
	var out userKeys
	out.err = pages(ctx, func(marker string) (string, error) {
		var page struct {
			Keys      []accessKey `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
			Truncated bool        `xml:"ListAccessKeysResult>IsTruncated"`
			Marker    string      `xml:"ListAccessKeysResult>Marker"`
		}
		form := url.Values{"UserName": {user}}
		if marker != "" {
			form.Set("Marker", marker)
		}
		if err := s.client.xml(ctx, request{op: "iam:ListAccessKeys", region: s.region, form: form}, &page); err != nil {
			return "", err
		}
		out.keys = append(out.keys, page.Keys...)
		if !page.Truncated {
			return "", nil
		}
		return page.Marker, nil
	})
	out.keys = out.keys[:min(len(out.keys), 10)]
	for i := range out.keys {
		k := &out.keys[i]
		if !keyIDForm.MatchString(k.ID) {
			continue
		}
		var used struct {
			Date string `xml:"GetAccessKeyLastUsedResult>AccessKeyLastUsed>LastUsedDate"`
		}
		if err := s.client.xml(ctx, request{op: "iam:GetAccessKeyLastUsed", region: s.region, form: url.Values{"AccessKeyId": {k.ID}}}, &used); err != nil {
			s.fail("iam:GetAccessKeyLastUsed", "access keys", k.ID, err)
			continue
		}
		k.lastUsed, k.used = used.Date, true
	}
	return out
}

// readIAM reads the identities of the account, their policies and their
// credentials.
func (s *scan) readIAM(ctx context.Context) {
	s.readPasswordPolicy(ctx)
	rootMFA, rootKeys := s.readAccountSummary(ctx)
	s.readOIDCProviders(ctx)

	report, reportErr := s.credentialReport(ctx)
	s.fail("iam:GetCredentialReport", "accounts", s.account, reportErr)

	root := s.arn("iam", "", "root")
	p := map[string]any{model.PropIdentityKind: model.IdentityRoot}
	if rootMFA >= 0 {
		p[model.PropMFA] = rootMFA > 0
	}
	if row, ok := report[rootRow]; ok {
		n := 0
		for _, k := range []string{"access_key_1_active", "access_key_2_active"} {
			if row[k] == "true" {
				n++
			}
		}
		p[model.PropAWSAccessKeys] = n
		if t, ok := row.time("password_last_used"); ok {
			p[model.PropLastUsedAt] = model.FormatTime(t)
		}
	} else if rootKeys >= 0 {
		p[model.PropAWSAccessKeys] = rootKeys
	}
	rootID := s.node(model.NodeIdentity, root, "root", "", "AWS::IAM::Root", p)

	all, err := s.authorizationDetails(ctx)
	if err != nil {
		s.fail("iam:GetAccountAuthorizationDetails", "accounts", s.account, err)
		return
	}
	s.identities = append(s.identities, policy.Identity{Node: rootID, ARN: root, Account: s.account, Kind: model.IdentityRoot})

	groups := map[string]iamGroup{}
	for _, g := range all.groups {
		groups[g.Name] = g
		identity := policy.Identity{ARN: g.ARN, Account: s.account, Kind: model.IdentityGroup}
		s.policiesOf(&identity, all, g.Name, g.Inline, g.Attached, "")
		p := map[string]any{model.PropIdentityKind: model.IdentityGroup}
		setFullAccess(p, all, g.Attached)
		setTime(p, model.PropCreatedAt, g.Created)
		identity.Node = s.node(model.NodeIdentity, g.ARN, g.Name, "", "AWS::IAM::Group", p)
		s.identities = append(s.identities, identity)
	}
	s.addUsers(ctx, all, groups, report)
	s.addRoles(all)
}

// setFullAccess records whether a policy that is attached allows every action on
// every resource. Without one of them it can not be said that none does.
func setFullAccess(p map[string]any, all authorization, managed []attached) {
	missing := false
	for _, a := range managed {
		text, ok := all.policies[a.ARN]
		list, read := statements(text)
		if !ok || !read {
			missing = true
			continue
		}
		if slices.ContainsFunc(list, func(st rawStatement) bool {
			return st.Effect == "Allow" && len(st.Condition) == 0 &&
				slices.ContainsFunc(oneOrMany(st.Action), func(a string) bool { return a == "*" || a == "*:*" }) &&
				slices.Contains(oneOrMany(st.Resource), "*")
		}) {
			p[model.PropAWSFullAccess] = true
			return
		}
	}
	if !missing {
		p[model.PropAWSFullAccess] = false
	}
}

// policiesOf reads the policy documents of an identity. One that is missing or
// can not be read marks the identity, so that the absence of a right is not
// taken for an answer.
func (s *scan) policiesOf(identity *policy.Identity, all authorization, name string, inline []inlinePolicy, managed []attached, boundary string) {
	add := func(text string) {
		if d, ok := s.document(text, "identities", name); ok {
			identity.Policies = append(identity.Policies, *d)
		} else {
			identity.Unread = true
		}
	}
	for _, p := range inline {
		add(p.Document)
	}
	for _, a := range managed {
		text, ok := all.policies[a.ARN]
		if !ok {
			s.gaps.Add("reading a managed policy", "identities", name, errNotListed)
			identity.Unread = true
			continue
		}
		add(text)
	}
	if boundary == "" {
		return
	}
	if text, ok := all.policies[boundary]; ok {
		if d, ok := s.document(text, "identities", name); ok {
			identity.Boundary = d
			return
		}
	} else {
		s.gaps.Add("reading a permissions boundary", "identities", name, errNotListed)
	}
	identity.Unread = true
}

func (s *scan) addUsers(ctx context.Context, all authorization, groups map[string]iamGroup, report map[string]credentialRow) {
	users := all.users
	if len(users) > maxPrincipals {
		s.gaps.Say("there are %d users; the access keys of only %d were read", len(users), maxPrincipals)
	}
	listed := gather(ctx, users[:min(len(users), maxPrincipals)], func(ctx context.Context, u iamUser) userKeys {
		return s.accessKeys(ctx, u.Name)
	})
	now := s.now()
	for i, u := range users {
		identity := policy.Identity{ARN: u.ARN, Account: s.account, Kind: model.IdentityUser}
		s.policiesOf(&identity, all, u.Name, u.Inline, u.Attached, u.Boundary)
		for _, g := range u.Groups {
			group, ok := groups[g]
			if !ok {
				identity.Unread = true
				continue
			}
			s.policiesOf(&identity, all, u.Name, group.Inline, group.Attached, "")
		}
		p := map[string]any{
			model.PropIdentityKind:      model.IdentityUser,
			model.PropAWSDirectPolicies: len(u.Inline)+len(u.Attached) > 0,
		}
		setFullAccess(p, all, u.Attached)
		setTime(p, model.PropCreatedAt, u.Created)
		if tags := iamTags(u.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		if row, ok := report[u.Name]; ok {
			passwordFacts(p, row, now)
		}
		var keys []accessKey
		if i < len(listed) {
			if err := listed[i].err; err != nil {
				s.fail("iam:ListAccessKeys", "users", u.Name, err)
			} else {
				keys = listed[i].keys
				active := 0
				for _, k := range keys {
					if k.Status == "Active" {
						active++
					}
				}
				p[model.PropAWSAccessKeys] = active
			}
		}
		identity.Node = s.node(model.NodeIdentity, u.ARN, u.Name, "", "AWS::IAM::User", p)
		s.identities = append(s.identities, identity)
		for _, k := range keys {
			s.addKey(identity.Node, u.Name, k, now)
		}
	}
}

// passwordFacts reads the console password and the MFA of a user.
func passwordFacts(p map[string]any, row credentialRow, now time.Time) {
	switch row["mfa_active"] {
	case "true", "false":
		p[model.PropMFA] = row["mfa_active"] == "true"
	}
	switch row["password_enabled"] {
	case "false":
		p[model.PropConsoleAccess] = false
	case "true":
		p[model.PropConsoleAccess] = true
		used, ok := row.time("password_last_used")
		if ok {
			p[model.PropLastUsedAt] = model.FormatTime(used)
		} else if row["password_last_used"] == "no_information" || row["password_last_used"] == "N/A" {
			used, ok = row.time("password_last_changed")
		}
		if ok {
			p[model.PropAWSPasswordUnused] = days(used, now)
		}
	}
}

func (s *scan) addKey(owner, user string, k accessKey, now time.Time) {
	if !keyIDForm.MatchString(k.ID) {
		return
	}
	p := map[string]any{model.PropKeyID: k.ID, model.PropActive: k.Status == "Active"}
	created, hasCreated := parseTime(k.Created)
	if hasCreated {
		p[model.PropCreatedAt] = model.FormatTime(created)
	}
	if k.used {
		since, ok := parseTime(k.lastUsed)
		if ok {
			p[model.PropLastUsedAt] = model.FormatTime(since)
		}
		// A key that was never used has been idle since it was made.
		if k.lastUsed == "" {
			since, ok = created, hasCreated
		}
		if ok {
			p[model.PropUnusedDays] = days(since, now)
		}
	}
	// A key is not a resource the account holds directly, so it has no CONTAINS edge.
	id := nodeID(model.NodeAccessKey, s.arn("iam", "", "access-key/"+k.ID))
	p[model.PropProvider], p[model.PropAccount], p[model.PropNativeType] = model.SourceAWS, s.account, "AWS::IAM::AccessKey"
	s.b.Add(model.Node{ID: id, Type: model.NodeAccessKey, Label: k.ID + " of " + model.Short(user, 128), Properties: p})
	s.b.Link(owner, model.EdgeHasKey, id, nil)
}

func (s *scan) addRoles(all authorization) {
	for _, r := range all.roles {
		identity := policy.Identity{ARN: r.ARN, Account: s.account, Kind: model.IdentityRole}
		s.policiesOf(&identity, all, r.Name, r.Inline, r.Attached, r.Boundary)
		p := map[string]any{model.PropIdentityKind: model.IdentityRole, model.PropSignInName: r.ARN}
		setTime(p, model.PropCreatedAt, r.Created)
		setTime(p, model.PropLastUsedAt, r.LastUsed)
		setFullAccess(p, all, r.Attached)
		if tags := iamTags(r.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		if d, ok := s.document(r.Trust, "roles", r.Name); ok {
			identity.Trust = d
		} else {
			identity.Unread = true
			s.unknown[nodeID(model.NodeIdentity, r.ARN)+" "+model.PropAWSAnyServiceAccount] = true
		}
		identity.Node = s.node(model.NodeIdentity, r.ARN, r.Name, "", "AWS::IAM::Role", p)
		s.identities = append(s.identities, identity)
		for _, profile := range r.Profiles {
			s.profiles[profile] = r.ARN
		}
	}
}

func (s *scan) readPasswordPolicy(ctx context.Context) {
	var out struct {
		Policy struct {
			Length int `xml:"MinimumPasswordLength"`
			MaxAge int `xml:"MaxPasswordAge"`
			Reuse  int `xml:"PasswordReusePrevention"`
		} `xml:"GetAccountPasswordPolicyResult>PasswordPolicy"`
	}
	err := s.client.xml(ctx, request{op: "iam:GetAccountPasswordPolicy", region: s.region}, &out)
	custom := true
	switch {
	case fetch.CodeOf(err) == "NoSuchEntity":
		// Without a policy of its own an account has the default one.
		custom, out.Policy.Length = false, 8
	case err != nil:
		s.fail("iam:GetAccountPasswordPolicy", "accounts", s.account, err)
		return
	}
	s.b.Set(s.accountNode, model.PropAWSPasswordPolicy, custom)
	s.b.Set(s.accountNode, model.PropAWSPasswordLength, out.Policy.Length)
	s.b.Set(s.accountNode, model.PropAWSPasswordReuse, out.Policy.Reuse)
	s.b.Set(s.accountNode, model.PropAWSPasswordMaxAge, out.Policy.MaxAge)
}

// readAccountSummary returns whether the root user has MFA and keys, or -1 when
// that is unknown.
func (s *scan) readAccountSummary(ctx context.Context) (mfa, keys int) {
	mfa, keys = -1, -1
	var out struct {
		Entries []struct {
			Key   string `xml:"key"`
			Value string `xml:"value"`
		} `xml:"GetAccountSummaryResult>SummaryMap>entry"`
	}
	if err := s.client.xml(ctx, request{op: "iam:GetAccountSummary", region: s.region}, &out); err != nil {
		s.fail("iam:GetAccountSummary", "accounts", s.account, err)
		return
	}
	for _, e := range out.Entries {
		n, err := strconv.Atoi(e.Value)
		if err != nil || n < 0 {
			continue
		}
		switch e.Key {
		case "AccountMFAEnabled":
			mfa = n
		case "AccountAccessKeysPresent":
			keys = n
		}
	}
	return
}

func (s *scan) readOIDCProviders(ctx context.Context) {
	var out struct {
		ARNs []string `xml:"ListOpenIDConnectProvidersResult>OpenIDConnectProviderList>member>Arn"`
	}
	if err := s.client.xml(ctx, request{op: "iam:ListOpenIDConnectProviders", region: s.region}, &out); err != nil {
		s.fail("iam:ListOpenIDConnectProviders", "accounts", s.account, err)
		return
	}
	issuers := []string{}
	for _, arn := range out.ARNs {
		if _, issuer, ok := strings.Cut(arn, ":oidc-provider/"); ok {
			issuers = append(issuers, model.Short(issuer, maxLabel))
		}
	}
	slices.Sort(issuers)
	s.b.Set(s.accountNode, model.PropAWSOIDCProviders, issuers)
}
