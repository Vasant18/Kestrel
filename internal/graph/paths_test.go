package graph

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// The built-in path rules, each against an estate that has the path and against
// the same estate with one thing put right.
func TestBuiltinPathRules(t *testing.T) {
	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	set := &rules.Set{Paths: slices.DeleteFunc(slices.Clone(builtin.Paths), func(r rules.PathRule) bool {
		return !strings.HasPrefix(r.ID, "PATH-")
	})}
	const (
		bucket, identity, account = model.NodeBucket, model.NodeIdentity, model.NodeAccount
		vm, pod                   = model.NodeMachine, model.NodeWorkload
	)
	// build makes the estate; fixed says that the weak point is put right.
	type build func(c *cloud, fixed bool)
	expose := func(c *cloud, to string) {
		c.b.Link(c.internet(), model.EdgeExposes, to, props{model.PropScope: model.ScopeInternet})
	}
	cve := func(c *cloud, on, severity string) {
		id := c.shared(model.NodeCVE, model.CVENodeID("CVE-2026-7"), "CVE-2026-7", props{model.PropSeverity: severity})
		c.b.Link(on, model.EdgeHasCVE, id, props{model.PropSeverity: severity})
	}
	data := func(c *cloud, store string) {
		c.b.Link(store, model.EdgeHoldsData, c.shared(model.NodeDataClass, model.DataClassNodeID("ssn"), "ssn", nil), nil)
	}
	store := func(c *cloud, p props) string {
		p[model.PropAccount], p[model.PropDataScan] = "1", model.CVEScanOK
		return c.node(bucket, "invoices", p)
	}
	server := func(c *cloud, extra props) string {
		p := props{model.PropCVEScan: model.CVEScanOK}
		for k, v := range extra {
			p[k] = v
		}
		id := c.node(vm, "web", p)
		expose(c, id)
		return id
	}
	who := func(c *cloud, name string, p props) string { return c.node(identity, name, p) }
	key := func(holder model.NodeType) build {
		return func(c *cloud, fixed bool) {
			from := c.node(holder, "app", props{model.PropCVEScan: model.CVEScanOK})
			secret := c.shared(model.NodeSecret, model.SecretNodeID(from, "AWS_ACCESS_KEY_ID"), "AWS_ACCESS_KEY_ID",
				props{model.PropKeyID: "AKIAIOSFODNN7EXAMPLE"})
			c.b.Link(from, model.EdgeHasSecret, secret, nil)
			owner := who(c, "deployer", nil)
			k := c.node(model.NodeAccessKey, "k", props{model.PropKeyID: "AKIAIOSFODNN7EXAMPLE", model.PropActive: !fixed})
			c.b.Link(owner, model.EdgeHasKey, k, nil)
			c.b.Link(owner, model.EdgeCanRead, store(c, props{}), nil)
		}
	}
	cases := map[string]build{
		"PATH-001": func(c *cloud, fixed bool) {
			web, role := server(c, nil), who(c, "app", nil)
			cve(c, web, "HIGH")
			c.b.Link(web, model.EdgeRunsAs, role, nil)
			s := store(c, props{})
			c.b.Link(role, model.EdgeCanRead, s, nil)
			if !fixed {
				data(c, s)
			}
		},
		"PATH-002": func(c *cloud, fixed bool) {
			web, role := server(c, nil), who(c, "app", nil)
			cve(c, web, map[bool]string{false: "CRITICAL", true: "HIGH"}[fixed])
			c.b.Link(web, model.EdgeRunsAs, role, nil)
			c.b.Link(role, model.EdgeCanRead, store(c, props{}), nil)
		},
		"PATH-003": func(c *cloud, fixed bool) {
			web, role := server(c, nil), who(c, "app", nil)
			cve(c, web, map[bool]string{false: "HIGH", true: "MEDIUM"}[fixed])
			c.b.Link(web, model.EdgeRunsAs, role, nil)
			c.b.Link(role, model.EdgeControls, c.node(account, "1", nil), nil)
		},
		"PATH-004": func(c *cloud, fixed bool) {
			web, role := server(c, nil), who(c, "app", nil)
			c.b.Link(web, model.EdgeRunsAs, role, nil)
			acct := c.node(account, "1", nil)
			if !fixed {
				c.b.Link(role, model.EdgeControls, acct, nil)
			}
		},
		"PATH-005": func(c *cloud, fixed bool) {
			p := c.node(pod, "shop", props{model.PropPrivileged: !fixed, model.PropCVEScan: model.CVEScanOK})
			expose(c, p)
			node, role := c.node(vm, "node", nil), who(c, "node-role", nil)
			c.b.Link(p, model.EdgeRunsOn, node, nil)
			c.b.Link(node, model.EdgeRunsAs, role, nil)
			c.b.Link(role, model.EdgeCanRead, store(c, props{}), nil)
		},
		"PATH-006": func(c *cloud, fixed bool) { data(c, store(c, props{model.PropPublic: !fixed})) },
		"PATH-007": key(model.NodeFunction),
		"PATH-008": key(model.NodeRepository),
		"PATH-009": func(c *cloud, fixed bool) {
			outside, role := who(c, "partner", props{model.PropExternal: !fixed, model.PropIdentityKind: model.IdentityRole}), who(c, "ops", props{model.PropExternal: false})
			c.b.Link(outside, model.EdgeCanAssume, role, nil)
			c.b.Link(role, model.EdgeControls, c.node(account, "1", nil), nil)
		},
		"PATH-010": func(c *cloud, fixed bool) {
			outside := who(c, "partner", props{model.PropExternal: !fixed, model.PropIdentityKind: model.IdentityRole})
			s := store(c, props{})
			c.b.Link(outside, model.EdgeCanRead, s, nil)
			data(c, s)
		},
		"PATH-011": func(c *cloud, fixed bool) {
			u := who(c, "ann", props{model.PropConsoleAccess: true, model.PropMFA: fixed, model.PropExternal: false})
			c.b.Link(u, model.EdgeControls, c.node(account, "1", nil), nil)
		},
		"PATH-012": func(c *cloud, fixed bool) {
			web, role := server(c, props{model.PropAISystem: !fixed}), who(c, "app", nil)
			c.b.Link(web, model.EdgeRunsAs, role, nil)
			s := store(c, props{})
			c.b.Link(role, model.EdgeCanRead, s, nil)
			data(c, s)
		},
		"PATH-013": func(c *cloud, fixed bool) {
			web, role := server(c, nil), who(c, "app", props{model.PropEscalates: !fixed})
			c.b.Link(web, model.EdgeRunsAs, role, nil)
		},
	}
	for _, r := range set.Paths {
		if cases[r.ID] == nil {
			t.Errorf("%s has no case here", r.ID)
		}
	}
	for id, make := range cases {
		for _, fixed := range []bool{false, true} {
			c := newCloud(model.SourceAWS, "1")
			make(c, fixed)
			_, e := Judge([]model.Scan{c.scan()}, set, at)
			found := slices.ContainsFunc(e.Findings, func(f model.Finding) bool { return f.RuleID == id })
			if found == fixed {
				t.Errorf("%s: found is %v when the weak point being put right is %v; warnings %q", id, found, fixed, e.Warnings)
			}
		}
	}
}

// Azure and Google Cloud do not say whether a login has a second factor, or
// whether an identity is of another company. The rules that ask do not apply
// there, and do not keep a scan from being complete.
func TestPathRulesThatAskWhatAProviderDoesNotSay(t *testing.T) {
	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	c := newCloud(model.SourceAzure, "s")
	account := c.node(model.NodeAccount, "s", nil)
	for name, p := range map[string]props{"ann": nil, "bob": {model.PropConsoleAccess: true}, "cat": {model.PropMFA: false}} {
		c.b.Link(c.node(model.NodeIdentity, name, p), model.EdgeControls, account, nil)
	}
	vm := c.node(model.NodeMachine, "web", props{model.PropCVEScan: model.CVEScanOK})
	c.b.Link(c.internet(), model.EdgeExposes, vm, props{model.PropScope: model.ScopeInternet})
	app := c.node(model.NodeIdentity, "app", nil)
	c.b.Link(vm, model.EdgeRunsAs, app, nil)
	bucket := c.node(model.NodeBucket, "b", props{model.PropDataScan: model.CVEScanOK})
	c.b.Link(app, model.EdgeCanRead, bucket, nil)
	c.b.Link(bucket, model.EdgeHoldsData, c.shared(model.NodeDataClass, "data:payment_card", "payment cards", props{model.PropSensitive: true}), nil)
	kept := &rules.Set{}
	for _, r := range builtin.Paths {
		if slices.Contains([]string{"PATH-009", "PATH-010", "PATH-011", "PATH-012"}, r.ID) {
			kept.Paths = append(kept.Paths, r)
		}
	}
	_, e := Judge([]model.Scan{c.scan()}, kept, at)
	if len(kept.Paths) != 4 || !e.Complete || len(e.Findings) != 0 {
		t.Errorf("findings %+v, warnings %q", e.Findings, e.Warnings)
	}
}

// A value kept on an account, as Google Cloud's project metadata is, reaches
// whoever may read the account.
func TestKeyKeptOnAnAccountOpensAStore(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	c := newCloud(model.SourceGCP, "p")
	account := c.node(model.NodeAccount, "p", nil)
	secret := c.shared(model.NodeSecret, model.SecretNodeID(account, "AWS_ACCESS_KEY_ID"), "AWS_ACCESS_KEY_ID",
		props{model.PropKeyID: "AKIAIOSFODNN7EXAMPLE"})
	c.b.Link(account, model.EdgeHasSecret, secret, nil)
	owner := c.node(model.NodeIdentity, "deployer", nil)
	key := c.node(model.NodeAccessKey, "k", props{model.PropKeyID: "AKIAIOSFODNN7EXAMPLE", model.PropActive: true})
	c.b.Link(owner, model.EdgeHasKey, key, nil)
	c.b.Link(owner, model.EdgeControls, account, nil)
	_, e := Judge([]model.Scan{c.scan()}, set, at)
	if !slices.ContainsFunc(e.Findings, func(f model.Finding) bool { return f.RuleID == "PATH-007" }) {
		t.Errorf("no PATH-007: %+v; warnings %q", e.Findings, e.Warnings)
	}
}

// Only an account may end a way it started: a role that leads back to itself is
// not a way to another.
func TestAWayDoesNotEndWhereItStarted(t *testing.T) {
	set, err := rules.Parse([]byte(`
path_rules:
  - id: T-1
    severity: HIGH
    title: t
    why: w
    fix: f
    path:
      - {node: [IDENTITY], where: [{property: external, is: true}]}
      - {edge: [CAN_ASSUME], node: [IDENTITY], hops: 4}
`))
	if err != nil {
		t.Fatal(err)
	}
	c := newCloud(model.SourceAWS, "1")
	partner := c.node(model.NodeIdentity, "partner", props{model.PropExternal: true})
	role := c.node(model.NodeIdentity, "ops", props{model.PropExternal: false})
	c.b.Link(partner, model.EdgeCanAssume, role, nil)
	c.b.Link(role, model.EdgeCanAssume, partner, nil)
	_, e := Judge([]model.Scan{c.scan()}, set, at)
	if len(e.Findings) != 1 || len(e.Findings[0].Path) != 2 {
		t.Errorf("findings %+v, warnings %q", e.Findings, e.Warnings)
	}
}
