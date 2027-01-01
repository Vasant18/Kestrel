package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// use is one permission on one set of resources.
type use struct{ action, set string }

// target is a resource with the permissions that read and change it.
type target struct {
	Resource
	service, region string
	read, write     []use
}

// uses says which permissions read or change a resource. A kind that IAM gives
// no access to, like an RDS database, has none.
func uses(r Resource) target {
	t := target{Resource: r}
	parts := strings.SplitN(r.ARN, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return t
	}
	t.service, t.region = parts[2], parts[3]
	on := func(set string, actions ...string) []use {
		out := make([]use, len(actions))
		for i, a := range actions {
			out[i] = use{t.service + ":" + a, set}
		}
		return out
	}
	switch {
	case t.service == "s3" && r.Type == model.NodeBucket:
		t.read = on(r.ARN+"/*", "GetObject")
		t.write = append(on(r.ARN+"/*", "PutObject", "DeleteObject"), on(r.ARN, "PutBucketPolicy")...)
	case t.service == "dynamodb" && strings.HasPrefix(parts[5], "table/"):
		t.read = on(r.ARN, "GetItem", "BatchGetItem", "Query", "Scan")
		t.write = on(r.ARN, "PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem", "DeleteTable")
	case t.service == "secretsmanager":
		t.read = on(r.ARN, "GetSecretValue")
		t.write = on(r.ARN, "PutSecretValue", "UpdateSecret", "DeleteSecret", "PutResourcePolicy")
	case t.service == "ssm" && strings.HasPrefix(parts[5], "parameter/"):
		t.read = on(r.ARN, "GetParameter", "GetParameters", "GetParametersByPath")
		t.write = on(r.ARN, "PutParameter")
	case t.service == "kms" && strings.HasPrefix(parts[5], "key/"):
		t.read = on(r.ARN, "Decrypt")
		t.write = on(r.ARN, "PutKeyPolicy", "ScheduleKeyDeletion", "DisableKey", "CreateGrant")
	case t.service == "sqs":
		t.read = on(r.ARN, "ReceiveMessage")
		t.write = on(r.ARN, "SendMessage", "DeleteMessage", "PurgeQueue")
	case t.service == "sns":
		t.read = on(r.ARN, "Subscribe")
		t.write = on(r.ARN, "Publish")
	case t.service == "ecr" && strings.HasPrefix(parts[5], "repository/"):
		t.read = on(r.ARN, "BatchGetImage")
		t.write = on(r.ARN, "PutImage", "SetRepositoryPolicy")
	}
	return t
}

// hasOwnPolicy says whether the service lets a policy on the resource open it.
func (t *target) hasOwnPolicy() bool {
	switch t.service {
	case "s3", "sqs", "sns", "kms", "secretsmanager", "dynamodb", "ecr":
		return len(t.read) > 0
	case "lambda": // no edges to a function, only who it is open to
		return t.Type == model.NodeFunction
	}
	return false
}

// openness is what the policy on a resource says about strangers.
type openness struct {
	public, publicUnsure bool
	outside, unsure      bool            // shared with another account, or it can not be told
	accounts             map[string]bool // outside accounts a statement for "*" is limited to
	principals           []string        // outside principals named in an Allow
}

// The condition keys of a call through a function's web address.
const (
	urlAuthKey = "lambda:functionurlauthtype"
	urlCallKey = "lambda:invokedviafunctionurl"
)

// atAddress is a function's policy as it applies with the address the function
// has: auth is its AuthType, or "" when it has none. A statement for an address
// that is gone, or that asks for another kind of sign-in, is left out.
func atAddress(d *Document, auth string) *Document {
	r := &request{extra: map[string]string{}}
	if auth != "" {
		r.extra[urlAuthKey], r.extra[urlCallKey] = strings.ToUpper(auth), "true"
	}
	out := &Document{}
next:
	for _, s := range d.statements {
		onlyAddress := !s.notAction && !slices.ContainsFunc(s.actions, func(a string) bool { return a != "lambda:invokefunctionurl" })
		if auth == "" && onlyAddress {
			continue
		}
		var rest []condition
		for _, c := range s.conditions {
			if c.key != urlAuthKey && c.key != urlCallKey {
				rest = append(rest, c)
				continue
			}
			switch c.judge(r) {
			case no:
				continue next
			case maybe:
				rest = append(rest, c)
			}
		}
		s.conditions = rest
		out.statements = append(out.statements, s)
	}
	return out
}

// foreign reports whether a principal element names someone outside the account,
// and gives the ARN to know it by.
func foreign(value, account, partition string) (string, bool) {
	if isAccount(value) {
		value = "arn:" + partition + ":iam::" + value + ":root"
	}
	parts := strings.SplitN(value, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || !isAccount(parts[4]) || parts[4] == account {
		return "", false
	}
	return value, true
}

// ofRole gives the role behind the ARN of a role session, without the path that
// ARN lacks, and any other ARN as it is.
func ofRole(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) == 6 && parts[2] == "sts" {
		if rest, ok := strings.CutPrefix(parts[5], "assumed-role/"); ok {
			role, _, _ := strings.Cut(rest, "/")
			return "arn:" + parts[1] + ":iam::" + parts[4] + ":role/" + role
		}
	}
	return arn
}

// deniedToAll reports whether a Deny without conditions takes from everyone what
// an Allow gives.
func deniedToAll(d *Document, allow *statement) bool {
	if allow.notAction {
		return false
	}
	for _, action := range allow.actions {
		covered := slices.ContainsFunc(d.statements, func(s statement) bool {
			if s.allow || !s.principals.any || s.notPrincipal || s.notAction || s.notResource || len(s.conditions) > 0 {
				return false
			}
			if !matchAction(s.actions, action) {
				return false
			}
			for _, r := range allow.resources {
				if !matchAnyARN(s.resources, r) && len(s.resources) > 0 {
					return false
				}
			}
			return len(allow.resources) > 0 || len(s.resources) == 0 || slices.Contains(s.resources, "*")
		})
		if !covered {
			return false
		}
	}
	return true
}

func openTo(d *Document, account, partition string) openness {
	o := openness{accounts: map[string]bool{}}
	for i := range d.statements {
		s := &d.statements[i]
		if !s.allow || deniedToAll(d, s) {
			continue
		}
		// NotPrincipal with Allow lets in everyone who is not listed.
		if s.principals.any || s.notPrincipal {
			r := s.limit()
			o.public = o.public || r.everyone
			o.publicUnsure = o.publicUnsure || r.unsure
			o.unsure = o.unsure || r.unsure || r.limited
			o.outside = o.outside || r.everyone || r.org
			for _, a := range r.accounts {
				if a != account {
					o.outside, o.accounts[a] = true, true
				}
			}
			continue
		}
		for _, v := range s.principals.aws {
			if arn, ok := foreign(v, account, partition); ok {
				o.outside = true
				o.principals = append(o.principals, arn)
			}
		}
	}
	slices.Sort(o.principals)
	o.principals = slices.Compact(o.principals)
	return o
}

// principalOf tells what an ARN of a principal is.
func principalOf(arn string) actor {
	parts := strings.SplitN(arn, ":", 6)
	a := actor{arn: arn, account: parts[4], kind: model.IdentityRole}
	switch {
	case parts[5] == "root":
		// Any principal of the account that its own policies allow.
		a.arn, a.kind = "", model.IdentityRoot
	case strings.HasPrefix(parts[5], "user/"):
		a.kind = model.IdentityUser
	}
	return a
}

// stub adds the node of a principal outside the account and returns its id.
func (e *evaluator) stub(arn string) string {
	who := principalOf(arn)
	arn = ofRole(arn)
	id := model.ResourceID(model.NodeIdentity, model.SourceAWS, arn)
	kind := who.kind
	label := arn[strings.LastIndexByte(arn, '/')+1:] + " in account " + who.account
	if who.arn == "" {
		label = "account " + who.account
	}
	e.out.nodes[id] = model.Node{ID: id, Type: model.NodeIdentity, Label: model.Short(label, 200), Properties: map[string]any{
		model.PropStub: true, model.PropProvider: model.SourceAWS, model.PropAccount: who.account,
		model.PropIdentityKind: kind, model.PropExternal: true,
	}}
	return id
}

// everyone adds the node that stands for anyone and returns its id.
func (e *evaluator) everyone() string {
	id := model.ResourceID(model.NodeIdentity, model.SourceAWS, "*")
	e.out.nodes[id] = model.Node{ID: id, Type: model.NodeIdentity, Label: "Anyone", Properties: map[string]any{
		model.PropStub: true, model.PropProvider: model.SourceAWS,
		model.PropIdentityKind: model.IdentityEveryone, model.PropExternal: true,
	}}
	return id
}

// shared judges who outside the account a resource's own policy and access
// control list let in, and draws their edges.
func (e *evaluator) shared(t *target) {
	if !t.hasOwnPolicy() {
		return
	}
	account := cmp.Or(t.Account, e.in.Account)
	acl := t.service == "s3" && t.ACLPublic && !t.BlockACL
	if t.Unread {
		e.out.warnings["aws: the policy of some resources was not read, so who they are open to is unknown"] = true
	}
	var o openness
	// An unread resource may still have the policy: something else of it, like
	// its access list, was not read. What the policy lets in is then still drawn.
	if t.Policy != nil {
		doc := t.Policy
		if t.service == "lambda" && t.FunctionURL != nil {
			doc = atAddress(doc, *t.FunctionURL)
		}
		o = openTo(doc, account, e.partition)
	}
	// Block Public Access keeps a public policy to the owner's own account. S3
	// counts a policy with a condition Kestrel can not judge as public.
	blocked := t.service == "s3" && t.BlockAll && (o.public || o.publicUnsure)
	if blocked {
		o = openness{}
	}
	if !t.Unread {
		switch {
		case o.public || acl:
			e.out.set(t.Node, model.PropPublic, true)
		case !o.publicUnsure:
			e.out.set(t.Node, model.PropPublic, false)
		}
		switch {
		case o.outside || acl:
			e.out.set(t.Node, model.PropSharedOutside, true)
		case !o.unsure:
			e.out.set(t.Node, model.PropSharedOutside, false)
		}
	}
	if acl {
		from := e.everyone()
		e.out.link(from, model.EdgeCanRead, t.Node, "bucket ACL",
			grant{maybe, []string{"what the access control list grants was not read"}})
	}
	if t.Policy == nil || blocked {
		return
	}
	sc := &scope{attached: t.Policy, outsider: true, delegated: t.service == "kms"}
	if o.public || o.publicUnsure {
		e.reaches(sc, t, actor{anonymous: true, kind: model.IdentityEveryone}, "*")
	}
	for account := range o.accounts {
		o.principals = append(o.principals, "arn:"+e.partition+":iam::"+account+":root")
	}
	slices.Sort(o.principals)
	for _, arn := range slices.Compact(o.principals) {
		e.reaches(sc, t, principalOf(arn), arn)
	}
}

// reaches draws what a principal outside the account can do with a resource.
func (e *evaluator) reaches(sc *scope, t *target, who actor, arn string) {
	// The scanned account's own identities are judged with their policies.
	if who.account == e.in.Account {
		return
	}
	for _, side := range []struct {
		kind model.EdgeType
		uses []use
	}{{model.EdgeCanRead, t.read}, {model.EdgeCanWrite, t.write}} {
		for _, u := range side.uses {
			g := e.try(sc, t, who, u)
			if side.kind == model.EdgeCanRead && t.underKey() {
				// S3 refuses a request without a sign-in for an object under a
				// KMS key.
				if who.anonymous && t.service == "s3" {
					continue
				}
				g = least(g, e.decrypt(sc, t, who))
			}
			if g.level == no {
				continue
			}
			from := ""
			if who.anonymous {
				from = e.everyone()
			} else {
				from = e.stub(arn)
			}
			e.out.link(from, side.kind, t.Node, u.action, g)
		}
	}
}

// underKey reports whether reading the store takes its key too. ECR decrypts an
// image itself.
func (t *target) underKey() bool { return t.KeyForData != "" && t.service != "ecr" }

// try asks whether the sender may use one permission on the resource.
func (e *evaluator) try(sc *scope, t *target, who actor, u use) grant {
	r := request{who: who, action: strings.ToLower(u.action), resourceAccount: cmp.Or(t.Account, e.in.Account)}
	return sc.can(r, u.set, "")
}

// decrypt asks whether the sender may use the key a store is encrypted with.
func (e *evaluator) decrypt(sc *scope, t *target, who actor) grant {
	key, ok := e.keys[t.KeyForData]
	if !ok {
		return grant{maybe, []string{"kms:Decrypt on a key that was not read"}}
	}
	through := &scope{
		identity: sc.identity, boundary: sc.boundary, root: sc.root, outsider: sc.outsider,
		attached: key.Policy, delegated: true, unread: key.Unread,
	}
	r := request{
		who: who, action: "kms:decrypt", resource: key.ARN, resourceAccount: cmp.Or(key.Account, e.in.Account),
		extra: map[string]string{"kms:viaservice": t.service + "." + cmp.Or(t.region, uses(key).region) + ".amazonaws.com"},
	}
	g := through.decide(&r)
	g.notes = append([]string(nil), g.notes...)
	for i := range g.notes {
		g.notes[i] = "kms:Decrypt: " + g.notes[i]
	}
	return g
}
