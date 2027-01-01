package graph

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

func warned(t *testing.T, g *Graph, text string) {
	t.Helper()
	if len(g.limits) != 1 || !strings.Contains(g.limits[0], text) {
		t.Errorf("limits = %q, want one with %q", g.limits, text)
	}
}

// image adds an image with vulnerabilities and workloads that use it.
func (c *cloud) image(name string, cves, users int) (workloads []string) {
	image := c.shared(model.NodeImage, "image:"+name, name, props{model.PropCVEScan: model.CVEScanOK})
	for i := range cves {
		id := fmt.Sprintf("CVE-%s-%d", name, i)
		c.b.Link(image, model.EdgeHasCVE, c.shared(model.NodeCVE, "cve:"+id, id, props{model.PropSeverity: "CRITICAL"}), props{model.PropPackage: "p"})
	}
	for i := range users {
		w := c.node(model.NodeWorkload, fmt.Sprintf("prod/%s/%d", name, i), nil)
		c.b.Link(w, model.EdgeUsesImage, image, nil)
		workloads = append(workloads, w)
	}
	return workloads
}

func TestAHugeImageDoesNotStarveTheOthers(t *testing.T) {
	k := newCloud(model.SourceKubernetes, "prod")
	huge, small := k.image("a", 50, 10), k.image("b", 3, 2)
	g := assemble([]model.Scan{k.scan()}, 120, maxLinkWork)
	for _, w := range small {
		if len(g.Out(w, model.EdgeHasCVE)) != 3 || property(t, g, w, model.PropCVEScan) != model.CVEScanOK {
			t.Errorf("%s was not given its image's result", w)
		}
	}
	judged := 0
	for _, w := range huge {
		found, status := len(g.Out(w, model.EdgeHasCVE)), property(t, g, w, model.PropCVEScan)
		switch {
		case found == 50 && status == model.CVEScanOK:
			judged++
		case found != 0 || status != nil:
			t.Errorf("%s has %d vulnerabilities and status %v: all of them or unknown", w, found, status)
		}
	}
	if judged != 2 { // 120 - 6 leaves room for two
		t.Errorf("%d workloads of the huge image were judged", judged)
	}
	warned(t, g, "vulnerabilities of 8 workloads were not looked up")
}

func TestWhatALimitLeavesOutMakesTheResultIncomplete(t *testing.T) {
	k := newCloud(model.SourceKubernetes, "prod")
	k.image("a", 1, 1)
	g := assemble([]model.Scan{k.scan()}, 0, maxLinkWork)
	if e := Evaluate(g, &rules.Set{}, at); e.Complete || !slices.ContainsFunc(e.Warnings, func(w string) bool { return strings.Contains(w, "not looked up") }) {
		t.Errorf("complete = %v, warnings = %q", e.Complete, e.Warnings)
	}
}

func TestServiceAccountLimits(t *testing.T) {
	build := func(trust string) model.Scan {
		k := newCloud(model.SourceKubernetes, "prod")
		for i := range 20 {
			k.node(model.NodeIdentity, fmt.Sprintf("prod/default/s%d", i), props{
				model.PropOIDCSubjects: []string{"issuer system:serviceaccount:default:s"}})
		}
		for i := range 20 {
			k.shared(model.NodeIdentity, fmt.Sprintf("identity:gcp:r%d", i), "r", props{
				model.PropFederatedSubjects: []string{trust}})
		}
		return k.scan()
	}
	for name, trust := range map[string]string{
		"by name": "issuer system:serviceaccount:default:s", "by pattern": "issuer system:serviceaccount:default:*",
	} {
		t.Run(name, func(t *testing.T) {
			if g := assemble([]model.Scan{build(trust)}, 400, 400); len(g.limits) != 0 {
				t.Fatalf("limits = %q", g.limits)
			}
			warned(t, assemble([]model.Scan{build(trust)}, 399, 400), "cloud identity")
			warned(t, assemble([]model.Scan{build(trust)}, 400, 399), "cloud identity")
		})
	}
}

func TestKeyLimits(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	for i := range 5 {
		user := a.node(model.NodeIdentity, fmt.Sprintf("u%d", i), nil)
		key := a.node(model.NodeAccessKey, fmt.Sprintf("k%d", i), props{model.PropKeyID: "AKIA1", model.PropActive: true})
		a.b.Link(user, model.EdgeHasKey, key, nil)
		a.shared(model.NodeSecret, model.SecretNodeID("c", fmt.Sprint(i)), "key", props{model.PropKeyID: "AKIA1"})
	}
	if g := assemble([]model.Scan{a.scan()}, 25, 0); len(g.limits) != 0 {
		t.Fatalf("limits = %q", g.limits)
	}
	warned(t, assemble([]model.Scan{a.scan()}, 24, 0), "led to its owner")
}

func TestAPortThatWasNotLookedAtStaysUnknown(t *testing.T) {
	docker, aws := newCloud(model.SourceDocker, "h"), newCloud(model.SourceAWS, "1")
	net := docker.internet()
	vm := props{model.PropInstanceID: "aws:i-1", model.PropExposed: true, model.PropOpenPorts: []string{"tcp/22"}}
	host := docker.node(model.NodeMachine, "h", props{model.PropInstanceID: "aws:i-1"})
	aws.node(model.NodeMachine, "i-1", vm)
	web := docker.shared(model.NodeContainer, "container:web", "web", props{model.PropExposed: true})
	docker.b.Link(web, model.EdgeRunsOn, host, nil)
	docker.b.Link(net, model.EdgeExposes, web, props{model.PropScope: model.ScopeNetwork, model.PropPorts: []string{"0.0.0.0:80->80/tcp"}})
	g := assemble([]model.Scan{docker.scan(), aws.scan()}, maxLinks, 1)
	if !hasEdge(g, net, model.EdgeExposes, web) || property(t, g, web, model.PropExposed) != true {
		t.Error("a port nobody looked at is reported as closed")
	}
	warned(t, g, "1 containers")
	if g := assemble([]model.Scan{docker.scan(), aws.scan()}, maxLinks, 3); hasEdge(g, net, model.EdgeExposes, web) || len(g.limits) != 0 {
		t.Errorf("a closed port is still open, limits = %q", g.limits)
	}
}

func TestHostPortsReadsRanges(t *testing.T) {
	got, known := hostPorts([]string{"0.0.0.0:5000-5010->6000-6010/udp", "[::]:80->8080/tcp", "tcp/30080"})
	if want := []rules.PortRange{{From: 5000, To: 5010, Protocol: "udp"}, {From: 80, To: 80, Protocol: "tcp"}, {From: 30080, To: 30080, Protocol: "tcp"}}; !known || !slices.Equal(got, want) {
		t.Errorf("ports = %v, %v", got, known)
	}
	for _, bad := range []string{"0.0.0.0:->80/tcp", "0.0.0.0:1-x->1-2/tcp", ""} {
		if got, known := hostPorts([]string{"tcp/1", bad}); known {
			t.Errorf("%q was read as %v", bad, got)
		}
	}
}

// Many scans of one machine, load balancers in a circle and one image under
// thousands of workloads once took minutes or gigabytes.
func TestLargeInputsStayFast(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	k := newCloud(model.SourceKubernetes, "prod")
	k.image("a", 2000, 2000)
	hub := k.node(model.NodeBucket, "b", nil)
	for i := range 20_000 {
		m := k.node(model.NodeMachine, fmt.Sprintf("m%d", i), props{model.PropInstanceID: "aws:i-1"})
		k.b.Link(hub, model.EdgeContains, m, nil)
	}
	net, first := k.internet(), ""
	for i := range 20_000 {
		lb := k.node(model.NodeLoadBalancer, fmt.Sprintf("lb%d", i), nil)
		if i == 0 {
			first = lb
			k.b.Link(net, model.EdgeExposes, lb, props{model.PropScope: model.ScopeInternet})
		}
		k.b.Link(lb, model.EdgeRoutesTo, model.ResourceID(model.NodeLoadBalancer, k.source.Kind, fmt.Sprintf("lb%d", (i+1)%20_000)), nil)
	}
	scan, start := k.scan(), time.Now()
	g := Assemble([]model.Scan{scan})
	took := time.Since(start)
	t.Logf("%v, %d edges, first %s", took, len(g.Edges()), first)
	if took > 60*time.Second {
		t.Errorf("linking took %v", took)
	}
	warned(t, g, "not looked up")
}
