package graph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

func TestARealNodeReplacesAStubAddedBefore(t *testing.T) {
	g := New()
	g.AddNode(model.Node{ID: "x", Label: "guess", Properties: props{model.PropStub: true}})
	g.AddNode(model.Node{ID: "x", Type: model.NodeBucket, Label: "real", Properties: props{model.PropEncrypted: true}})
	n, _ := g.Node("x")
	if isStub(n) || n.Label != "real" || n.Type != model.NodeBucket {
		t.Errorf("node = %+v", n)
	}
	g.AddNode(model.Node{ID: "x", Label: "guess", Properties: props{model.PropStub: true, model.PropEncrypted: false}})
	if n, _ := g.Node("x"); isStub(n) || n.Properties[model.PropEncrypted] != true {
		t.Errorf("a stub changed a node: %+v", n)
	}
}

func TestAClosedPortBehindALoadBalancerIsStillReached(t *testing.T) {
	k := newCloud(model.SourceDocker, "h")
	net := k.internet()
	vm := k.node(model.NodeMachine, "h", props{model.PropExposed: false})
	web := k.node(model.NodeContainer, "web", props{model.PropExposed: true})
	lb := k.node(model.NodeLoadBalancer, "lb", nil)
	k.b.Link(web, model.EdgeRunsOn, vm, nil)
	k.b.Link(net, model.EdgeExposes, web, props{model.PropScope: model.ScopeNetwork, model.PropPorts: []string{"0.0.0.0:80->80/tcp"}})
	k.b.Link(lb, model.EdgeRoutesTo, web, nil)
	g := Assemble([]model.Scan{k.scan()})
	if property(t, g, web, model.PropExposed) != true {
		t.Error("the load balancer still leads to the container")
	}
	if hasEdge(g, net, model.EdgeExposes, web) {
		t.Error("the closed port is still an edge")
	}
}

// On the host's network a container can listen on ports that Docker does not list.
func TestHostNetworkPortsAreNotKnown(t *testing.T) {
	k := newCloud(model.SourceDocker, "h")
	net := k.internet()
	vm := k.node(model.NodeMachine, "h", props{model.PropExposed: true, model.PropOpenPorts: []string{"tcp/22"}})
	web := k.node(model.NodeContainer, "web", props{model.PropExposed: true, model.PropHostNetwork: true})
	k.b.Link(web, model.EdgeRunsOn, vm, nil)
	k.b.Link(net, model.EdgeExposes, web, props{model.PropScope: model.ScopeNetwork, model.PropPorts: []string{"0.0.0.0:80->80/tcp"}})
	if g := Assemble([]model.Scan{k.scan()}); property(t, g, web, model.PropExposed) != true {
		t.Error("a container on the host's network was called unreachable")
	}
}

func TestReadOnlyMountsAndEscapes(t *testing.T) {
	k := newCloud(model.SourceDocker, "h")
	vm := k.node(model.NodeMachine, "h", nil)
	for path, want := range map[string]bool{"/etc": false, "/var/run/docker.sock": true} {
		c := k.node(model.NodeContainer, strings.ReplaceAll(path, "/", "-"), nil)
		p := k.shared(model.NodeHostPath, model.HostPathNodeID("h", path), path, props{model.PropSensitive: true})
		k.b.Link(c, model.EdgeRunsOn, vm, nil)
		k.b.Link(c, model.EdgeMounts, p, props{model.PropSensitive: true, model.PropReadWrite: false})
		if got := hasEdge(Assemble([]model.Scan{k.scan()}), c, model.EdgeCanEscape, vm); got != want {
			t.Errorf("%s read-only: escape = %v, want %v", path, got, want)
		}
	}
}

// Two providers can give the same id to an account.
func TestAWholeAccountIsOfOneProvider(t *testing.T) {
	x, other := newEstate(scanned()), newCloud(model.SourceGCP, "1")
	account := x.node(model.NodeAccount, "1", props{model.PropAccount: "1"})
	other.node(model.NodeBucket, "a-foreign", props{model.PropAccount: "1"})
	x.b.Link(x.role, model.EdgeCanRead, account, props{model.PropAllOf: string(model.NodeBucket)})
	e := judge(t, toData, x.scan(), other.scan())
	if len(e.Findings) != 1 || strings.Contains(e.Findings[0].Description, "a-foreign") || strings.Contains(e.Findings[0].Description, "buckets") {
		t.Errorf("findings = %+v", e.Findings)
	}
}

func TestAPathDoesNotReturnToItsSubject(t *testing.T) {
	c := newCloud(model.SourceAWS, "1")
	a := c.node(model.NodeIdentity, "a", nil)
	b := c.node(model.NodeIdentity, "b", nil)
	c.b.Link(a, model.EdgeCanAssume, b, nil)
	c.b.Link(b, model.EdgeCanAssume, a, nil)
	const text = `path_rules:
  - id: P
    severity: LOW
    title: t
    path:
      - {node: [IDENTITY], subject: true}
      - {edge: [CAN_ASSUME], node: [IDENTITY], hops: 2}
`
	set := ruleSet(t, text)
	for _, m := range newPaths(Assemble([]model.Scan{c.scan()}), at).matches(&set.Paths[0], nil) {
		if len(m.ends) != 1 || m.ends[0].node == m.subject {
			t.Errorf("%s leads to %d ends, the first %s", m.subject, len(m.ends), m.ends[0].node)
		}
	}
}

func TestTheStepLimitIsSaid(t *testing.T) {
	x := newEstate(scanned())
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	set := ruleSet(t, toData)
	e := &evaluator{g: Assemble([]model.Scan{x.scan()}), at: at}
	p := newPaths(e.g, at)
	p.steps = 2
	e.path(p, &set.Paths[0])
	e.path(p, &set.Paths[0])
	got := strings.Join(e.warnings, "\n")
	if !strings.Contains(got, "was not finished") || !strings.Contains(got, "was not judged") {
		t.Errorf("warnings = %q", got)
	}
	for _, c := range e.checks {
		if c.Unknown == 0 {
			t.Errorf("check = %+v", c)
		}
	}
}

func TestDataIsNotKnownWithoutAScan(t *testing.T) {
	const text = `path_rules:
  - id: P
    severity: LOW
    title: t
    path:
      - {node: [IDENTITY]}
      - {edge: [CAN_READ], node: [BUCKET]}
      - {has: {edge: HOLDS_DATA}}
`
	c := newCloud(model.SourceAWS, "1")
	c.b.Link(c.node(model.NodeIdentity, "i", nil), model.EdgeCanRead, c.node(model.NodeBucket, "b", nil), nil)
	if e := judge(t, text, c.scan()); e.Complete || e.Checks[0].Unknown != 1 {
		t.Errorf("without a scan: %+v", e.Checks)
	}
	c.node(model.NodeBucket, "b", props{model.PropDataScan: model.CVEScanOK})
	if e := judge(t, text, c.scan()); !e.Complete || e.Checks[0].Passed != 1 {
		t.Errorf("with a scan: %+v %v", e.Checks, e.Warnings)
	}
}

func TestARuleThatMayNotApplyIsNotAFinding(t *testing.T) {
	const text = `posture_rules:
  - id: P
    severity: LOW
    category: data
    title: t
    resource: DATABASE
    applies: [{property: engine, is: postgres}]
    where: [{property: encrypted, is: false}]
    fix: f
`
	c := newCloud(model.SourceAWS, "1")
	c.node(model.NodeDatabase, "d", props{model.PropEncrypted: false})
	e := judge(t, text, c.scan())
	if len(e.Findings) != 0 || e.Checks[0].Unknown != 1 || !strings.Contains(strings.Join(e.Warnings, ""), "engine") {
		t.Errorf("findings %d, checks %+v, warnings %v", len(e.Findings), e.Checks, e.Warnings)
	}
}

func TestOneRuleHasALimitOfFindings(t *testing.T) {
	const text = `posture_rules:
  - {id: P, severity: LOW, category: data, title: t, resource: DISK, where: [{property: encrypted, is: false}], fix: f}
`
	c := newCloud(model.SourceAWS, "1")
	for i := range maxFindings + 3 {
		c.node(model.NodeDisk, fmt.Sprint(i), props{model.PropEncrypted: false})
	}
	e := judge(t, text, c.scan())
	if len(e.Findings) != maxFindings || e.Checks[0].Failed != maxFindings+3 || e.Complete || len(e.Warnings) != 1 {
		t.Errorf("findings %d, checks %+v, warnings %v", len(e.Findings), e.Checks, e.Warnings)
	}
}

func TestStaticRulesLeaveStubsAlone(t *testing.T) {
	c := newCloud(model.SourceDocker, "h")
	c.node(model.NodeContainer, "gone", props{model.PropStub: true})
	set := &rules.Set{Static: ruleSet(t, "static_rules:\n  - {id: S, severity: LOW, title: t, conditions: {is_root: true}}\n").Static}
	if _, e := Judge([]model.Scan{c.scan()}, set, at); e.Checks[0].Unknown != 0 || len(e.Warnings) != 0 {
		t.Errorf("checks %+v, warnings %v", e.Checks, e.Warnings)
	}
}

// A service behind a load balancer has no public address of its own.
func TestAWorkloadBehindALoadBalancerIsExposed(t *testing.T) {
	for name, tt := range map[string]struct {
		scope string
		want  bool
	}{"internet": {model.ScopeInternet, true}, "network": {model.ScopeNetwork, false}, "internal": {"", false}} {
		k := newCloud(model.SourceAWS, "1")
		net := k.internet()
		outer, inner := k.node(model.NodeLoadBalancer, "outer", nil), k.node(model.NodeLoadBalancer, "inner", nil)
		web := k.node(model.NodeWorkload, "web", props{model.PropExposed: false, model.PropCVEScan: model.CVEScanOK, model.PropIsRoot: true})
		secret := k.shared(model.NodeSecret, "secret:env:1", "DB_PASSWORD", props{model.PropEnvName: "DB_PASSWORD"})
		if tt.scope != "" {
			k.b.Link(net, model.EdgeExposes, outer, props{model.PropScope: tt.scope})
		}
		k.b.Link(outer, model.EdgeRoutesTo, inner, nil)
		k.b.Link(inner, model.EdgeRoutesTo, outer, nil) // a circle must end
		k.b.Link(inner, model.EdgeRoutesTo, web, nil)
		k.b.Link(web, model.EdgeHasSecret, secret, nil)
		set, err := rules.Builtin()
		if err != nil {
			t.Fatal(err)
		}
		g, e := Judge([]model.Scan{k.scan()}, set, at)
		if got := property(t, g, web, model.PropExposed); got != tt.want {
			t.Errorf("%s: exposed = %v, want %v", name, got, tt.want)
		}
		var found bool
		for _, f := range e.Findings {
			if f.RuleID == "TOXIC-003" {
				found = true
				if !strings.Contains(f.Description, "reachable from the internet") {
					t.Errorf("%s: %s", name, f.Description)
				}
			}
		}
		if found != tt.want {
			t.Errorf("%s: finding = %v, want %v", name, found, tt.want)
		}
	}
}
