package graph

import (
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestAStubGivesWayToTheRealNode(t *testing.T) {
	kube, aws := newCloud(model.SourceKubernetes, "prod"), newCloud(model.SourceAWS, "1")
	role := aws.node(model.NodeIdentity, "arn:aws:iam::1:role/app", props{model.PropAdmin: true})
	// The Kubernetes scan names the role and claims something about it.
	kube.shared(model.NodeIdentity, role, "app", props{model.PropAdmin: false})

	g := Assemble([]model.Scan{kube.scan()})
	if property(t, g, role, model.PropStub) != true {
		t.Error("a node of another source is not marked as a stub")
	}
	for _, scans := range [][]model.Scan{{kube.scan(), aws.scan()}, {aws.scan(), kube.scan()}} {
		g = Assemble(scans)
		if property(t, g, role, model.PropAdmin) != true || property(t, g, role, model.PropStub) != nil {
			t.Error("the node its own source read has to win")
		}
	}
}

func TestAConditionalEdgeGivesWay(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	user, bucket := a.node(model.NodeIdentity, "u", nil), a.node(model.NodeBucket, "b", nil)
	a.b.Link(user, model.EdgeCanRead, bucket, props{model.PropConditional: true, model.PropCondition: "aws:SourceIp"})
	a.b.Link(user, model.EdgeCanRead, bucket, nil)
	e := Assemble([]model.Scan{a.scan()}).Out(user, model.EdgeCanRead)
	if len(e) != 1 || model.Bool(e[0].Properties, model.PropConditional) {
		t.Errorf("edges = %+v", e)
	}
}

func TestOneMachineSeenTwice(t *testing.T) {
	kube, aws := newCloud(model.SourceKubernetes, "prod"), newCloud(model.SourceAWS, "1")
	vm := aws.node(model.NodeMachine, "i-1", props{model.PropInstanceID: "aws:i-1", model.PropOS: "cloud"})
	node := kube.node(model.NodeMachine, "prod/node/a", props{model.PropInstanceID: "aws:i-1", model.PropOS: "kube", model.PropPrivateIP: "10.0.0.1"})
	pod := kube.node(model.NodeWorkload, "prod/default/web", nil)
	kube.b.Link(pod, model.EdgeRunsOn, node, nil)
	// Two machines nobody named are not one machine.
	aws.node(model.NodeMachine, "i-2", nil)
	aws.node(model.NodeMachine, "i-3", nil)

	g := Assemble([]model.Scan{kube.scan(), aws.scan()})
	if _, there := g.Node(node); there {
		t.Error("the cluster's node is still there")
	}
	if !hasEdge(g, pod, model.EdgeRunsOn, vm) {
		t.Error("the edge did not move to the cloud's machine")
	}
	if property(t, g, vm, model.PropOS) != "cloud" || property(t, g, vm, model.PropPrivateIP) != "10.0.0.1" {
		t.Error("the cloud's word wins and the cluster fills the gaps")
	}
	if len(g.NodesOfType(model.NodeMachine)) != 3 {
		t.Error("machines without an instance id were joined")
	}
}

func TestExposureOfAPublishedPort(t *testing.T) {
	for name, tt := range map[string]struct {
		machine   props
		published string
		exposed   any
		scope     string // "" when the edge must be gone
	}{
		"open":             {props{model.PropExposed: true, model.PropOpenPorts: []string{"tcp/8000-9000"}}, "0.0.0.0:8081->80/tcp", true, model.ScopeInternet},
		"other port open":  {props{model.PropExposed: true, model.PropOpenPorts: []string{"tcp/22"}}, "0.0.0.0:8081->80/tcp", false, ""},
		"not reachable":    {props{model.PropExposed: false}, "0.0.0.0:8081->80/tcp", false, ""},
		"same number, udp": {props{model.PropExposed: true, model.PropOpenPorts: []string{"udp/8081"}}, "0.0.0.0:8081->80/tcp", false, ""},
		"nobody knows":     {props{}, "0.0.0.0:8081->80/tcp", true, model.ScopeNetwork},
		"ports not read":   {props{model.PropExposed: true}, "0.0.0.0:8081->80/tcp", true, model.ScopeNetwork},
	} {
		t.Run(name, func(t *testing.T) {
			docker, aws := newCloud(model.SourceDocker, "h"), newCloud(model.SourceAWS, "1")
			net := docker.internet()
			tt.machine[model.PropInstanceID] = "aws:i-1"
			aws.node(model.NodeMachine, "i-1", tt.machine)
			host := docker.node(model.NodeMachine, "h", props{model.PropInstanceID: "aws:i-1"})
			c := docker.node(model.NodeContainer, "web", props{model.PropExposed: true})
			docker.b.Link(c, model.EdgeRunsOn, host, nil)
			docker.b.Link(net, model.EdgeExposes, c, props{model.PropScope: model.ScopeNetwork, model.PropPorts: []string{tt.published}})

			g := Assemble([]model.Scan{docker.scan(), aws.scan()})
			if got := property(t, g, c, model.PropExposed); got != tt.exposed {
				t.Errorf("exposed = %v, want %v", got, tt.exposed)
			}
			scope := ""
			for _, e := range g.In(c, model.EdgeExposes) {
				scope = model.String(e.Properties, model.PropScope)
			}
			if scope != tt.scope {
				t.Errorf("scope = %q, want %q", scope, tt.scope)
			}
		})
	}
}

func TestVulnerabilitiesOfAnImage(t *testing.T) {
	k := newCloud(model.SourceKubernetes, "prod")
	cve := k.shared(model.NodeCVE, model.CVENodeID("CVE-2026-1"), "CVE-2026-1", props{model.PropSeverity: "CRITICAL"})
	image := func(name, scan string) string {
		p := props{}
		if scan != "" {
			p[model.PropCVEScan] = scan
		}
		id := k.shared(model.NodeImage, model.ImageNodeID("sha256:"+name), name, p)
		k.b.Link(id, model.EdgeHasCVE, cve, props{model.PropSeverity: "CRITICAL"})
		return id
	}
	ok, failed, never := image("a", model.CVEScanOK), image("b", model.CVEScanFailed), image("c", "")
	for name, tt := range map[string]struct {
		images []string
		want   any
	}{
		"scanned":    {[]string{ok}, model.CVEScanOK},
		"one failed": {[]string{ok, failed}, model.CVEScanFailed},
		"never":      {[]string{never}, nil},
	} {
		w := k.node(model.NodeWorkload, "prod/default/"+strings.ReplaceAll(name, " ", "-"), nil)
		for _, i := range tt.images {
			k.b.Link(w, model.EdgeUsesImage, i, nil)
		}
		g := Assemble([]model.Scan{k.scan()})
		if got := property(t, g, w, model.PropCVEScan); got != tt.want {
			t.Errorf("%s: cve_scan = %v, want %v", name, got, tt.want)
		}
		if tt.want != nil && !hasEdge(g, w, model.EdgeHasCVE, cve) {
			t.Errorf("%s: the CVE did not reach the workload", name)
		}
	}
}

func TestEscapes(t *testing.T) {
	d := newCloud(model.SourceDocker, "h")
	host := d.node(model.NodeMachine, "h", nil)
	c := func(name string, p props) string {
		id := d.node(model.NodeContainer, name, p)
		d.b.Link(id, model.EdgeRunsOn, host, nil)
		return id
	}
	mount := func(id, path string, sensitive, write bool) {
		p := d.shared(model.NodeHostPath, model.HostPathNodeID("h", path), path, props{model.PropSensitive: sensitive})
		d.b.Link(id, model.EdgeMounts, p, props{model.PropReadWrite: write})
	}
	want := map[string]bool{}
	want[c("privileged", props{model.PropPrivileged: true})] = true
	etc := c("etc", nil)
	mount(etc, "/etc", true, true)
	want[etc] = true
	data := c("data", nil)
	mount(data, "/srv/data", false, true)
	want[data] = false
	want[c("pid", props{model.PropHostPID: true})] = false
	want[c("plain", props{model.PropPrivileged: false})] = false

	g := Assemble([]model.Scan{d.scan()})
	for id, escapes := range want {
		if hasEdge(g, id, model.EdgeCanEscape, host) != escapes {
			t.Errorf("%s: escape = %v", id, !escapes)
		}
	}
}

func TestServiceAccountsBecomeCloudIdentities(t *testing.T) {
	const issuer = "oidc.eks.eu-west-1.amazonaws.com/id/ABC"
	k, aws := newCloud(model.SourceKubernetes, "prod"), newCloud(model.SourceAWS, "1")
	account := func(name, cloud string) string {
		p := props{model.PropOIDCSubjects: []string{issuer + " system:serviceaccount:shop:" + name}}
		if cloud != "" {
			p[model.PropCloudIdentity] = cloud
		}
		return k.node(model.NodeIdentity, "prod/shop/"+name, p)
	}
	arn := "arn:aws:iam::1:role/shop"
	role := aws.node(model.NodeIdentity, arn, props{model.PropSignInName: arn,
		model.PropFederatedSubjects: []string{issuer + " system:serviceaccount:shop:web*"}})
	web, unnamed, other := account("web", arn), account("web-2", ""), account("db", arn)

	g := Assemble([]model.Scan{k.scan(), aws.scan()})
	if !hasEdge(g, web, model.EdgeCanAssume, role) {
		t.Error("the service account the role trusts can not become it")
	}
	if hasEdge(g, unnamed, model.EdgeCanAssume, role) {
		t.Error("an account that names no role got one")
	}
	if hasEdge(g, other, model.EdgeCanAssume, role) {
		t.Error("an account the role does not trust got it")
	}
}

func TestAFoundKeyOpensItsIdentity(t *testing.T) {
	d, aws := newCloud(model.SourceDocker, "h"), newCloud(model.SourceAWS, "1")
	secret := func(id string) string {
		n := d.shared(model.NodeSecret, model.SecretNodeID("c", "KEY_"+id), "KEY_"+id, props{model.PropKeyID: id})
		return n
	}
	user := aws.node(model.NodeIdentity, "u", nil)
	key := func(id string, active bool) {
		k := aws.node(model.NodeAccessKey, id, props{model.PropKeyID: id, model.PropActive: active})
		aws.b.Link(user, model.EdgeHasKey, k, nil)
	}
	live, off, unknown := secret("AKIALIVE"), secret("AKIAOFF"), secret("AKIAGONE")
	key("AKIALIVE", true)
	key("AKIAOFF", false)
	g := Assemble([]model.Scan{d.scan(), aws.scan()})
	if !hasEdge(g, live, model.EdgeOpensSecret, user) {
		t.Error("the key in use is not linked to its user")
	}
	if hasEdge(g, off, model.EdgeOpensSecret, user) || hasEdge(g, unknown, model.EdgeOpensSecret, user) {
		t.Error("a key that is off, or that nobody has, opens something")
	}
}

func TestImagesLeadToTheirSource(t *testing.T) {
	d, code := newCloud(model.SourceDocker, "h"), newCloud(model.SourceCode, "github.com/acme/app")
	image := d.shared(model.NodeImage, model.ImageNodeID("sha256:a"), "app", props{model.PropSourceRepo: "github.com/acme/app"})
	repo := code.shared(model.NodeRepository, model.RepositoryNodeID("github.com/acme/app"), "acme/app", props{model.PropPublic: true})
	g := Assemble([]model.Scan{d.scan(), code.scan()})
	if !hasEdge(g, image, model.EdgeBuiltFrom, repo) || property(t, g, repo, model.PropPublic) != true {
		t.Error("the image is not linked to its repository")
	}
}
