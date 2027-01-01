package graph

import (
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestTouches(t *testing.T) {
	aws := newCloud(model.SourceAWS, "1")
	vm := aws.node(model.NodeMachine, "vm", props{model.PropInstanceID: "aws:i-1"})
	bucket := aws.node(model.NodeBucket, "b", nil)
	host := newCloud(model.SourceHost, "h")
	host.node(model.NodeMachine, "h", props{model.PropInstanceID: "aws:i-1"})
	azure := newCloud(model.SourceAzure, "2")
	azure.node(model.NodeBucket, "other", nil)
	// It names the bucket, which it can not read.
	azure.b.Add(model.Node{ID: bucket, Type: model.NodeBucket, Properties: props{model.PropStub: true}})
	// All three saw the same vulnerability.
	cve := ""
	for _, c := range []*cloud{aws, host, azure} {
		cve = c.shared(model.NodeCVE, model.CVENodeID("CVE-2026-7"), "CVE-2026-7", nil)
		c.internet()
	}
	g := Assemble([]model.Scan{azure.scan(), host.scan(), aws.scan()})
	onMachine := model.Finding{Path: []string{model.InternetID, vm}}
	onBucket := model.Finding{Resource: bucket}
	for _, tt := range []struct {
		name   string
		f      model.Finding
		source string
		want   bool
	}{
		{"the cloud's machine", onMachine, "aws:1", true},
		{"the same machine read as a host", onMachine, "host:h", true},
		{"a machine of another source", onMachine, "azure:2", false},
		{"a resource without a path", onBucket, "aws:1", true},
		{"a resource that was only named", onBucket, "azure:2", false},
		{"something shared", model.Finding{Path: []string{model.InternetID, cve}}, "azure:2", false},
	} {
		if got := g.Touches(tt.f, tt.source); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
	if g.Source(vm) == "" || g.Source("nobody") != "" {
		t.Errorf("source = %q", g.Source(vm))
	}
}

// The Docker scan and the host scan both read this machine, under one id.
func TestTouchesAMachineReadTwiceUnderOneID(t *testing.T) {
	scan := func(kind string, stub bool) model.Scan {
		b := model.NewBuilder()
		b.Add(model.Node{ID: "machine:host:h", Type: model.NodeMachine, Properties: props{model.PropStub: stub}})
		return *b.Scan(model.Source{Kind: kind, ID: "h"}, at, nil)
	}
	f := model.Finding{Resource: "machine:host:h"}
	g := Assemble([]model.Scan{scan(model.SourceDocker, false), scan(model.SourceHost, false)})
	if !g.Touches(f, "docker:h") || !g.Touches(f, "host:h") {
		t.Error("one of the two sources is forgotten")
	}
}

// A source that only names a machine has not read it.
func TestTouchesNotWhatWasOnlyNamedAndJoined(t *testing.T) {
	aws := newCloud(model.SourceAWS, "1")
	vm := aws.node(model.NodeMachine, "vm", props{model.PropInstanceID: "aws:i-1"})
	kube := newCloud(model.SourceKubernetes, "c")
	kube.node(model.NodeMachine, "node", props{model.PropInstanceID: "aws:i-1", model.PropStub: true})
	g := Assemble([]model.Scan{aws.scan(), kube.scan()})
	if len(g.NodesOfType(model.NodeMachine)) != 1 {
		t.Fatal("the machines were not joined")
	}
	if f := (model.Finding{Resource: vm}); g.Touches(f, "kubernetes:c") || !g.Touches(f, "aws:1") {
		t.Error("naming a machine counts as reading it")
	}
}
