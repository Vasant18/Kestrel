package graph

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)

type host struct {
	nodes []model.Node
	edges []model.Edge
}

type props = map[string]any

func (h *host) container(c, name string, p props) string {
	id := model.ContainerNodeID(strings.Repeat(c, 64))
	h.nodes = append(h.nodes, model.Node{ID: id, Type: model.NodeContainer, Label: name, Properties: p})
	return id
}

func (h *host) cve(container, cve, severity, pkg string) {
	id := model.CVENodeID(cve)
	h.nodes = append(h.nodes, model.Node{ID: id, Type: model.NodeCVE, Label: cve, Properties: props{model.PropSeverity: severity}})
	h.edges = append(h.edges, model.Edge{From: container, To: id, Type: model.EdgeHasCVE,
		Properties: props{model.PropSeverity: severity, model.PropPackage: pkg}})
}

func (h *host) mount(container, path string, node, edge props) {
	id := model.HostPathNodeID("lab", path)
	h.nodes = append(h.nodes, model.Node{ID: id, Type: model.NodeHostPath, Label: path, Properties: node})
	h.edges = append(h.edges, model.Edge{From: container, To: id, Type: model.EdgeMounts, Properties: edge})
}

func (h *host) secret(container, name string) {
	id := model.SecretNodeID(model.ContainerIDFromNode(container), name)
	h.nodes = append(h.nodes, model.Node{ID: id, Type: model.NodeSecret, Label: name, Properties: props{model.PropEnvName: name}})
	h.edges = append(h.edges, model.Edge{From: container, To: id, Type: model.EdgeHasSecret})
}

func exposedRoot(scan string) props {
	return props{model.PropExposed: true, model.PropIsRoot: true, model.PropPrivileged: false, model.PropCVEScan: scan}
}

func (h *host) scan(warnings ...string) model.Scan {
	return model.Scan{
		Source:  model.Source{Kind: model.SourceDocker, ID: "lab", Label: "lab"},
		TakenAt: at, Complete: len(warnings) == 0, Warnings: warnings, Nodes: h.nodes, Edges: h.edges,
	}
}

func defaults(t *testing.T) *rules.Set {
	t.Helper()
	set, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestStaticRules(t *testing.T) {
	a, b := strings.Repeat("a", 12), strings.Repeat("b", 12)
	tests := []struct {
		name      string
		host      func(*host)
		collector []string
		findings  []string
		complete  bool
		warnings  []string // substrings, one per warning, in order
	}{
		{name: "nothing running", host: func(*host) {}, complete: true},
		{name: "critical CVE on an exposed root container", complete: true,
			host:     func(h *host) { h.cve(h.container("a", "web", exposedRoot("ok")), "CVE-1", "CRITICAL", "p") },
			findings: []string{"TOXIC-001:" + a}},
		{name: "a high CVE is not critical", complete: true,
			host: func(h *host) { h.cve(h.container("a", "web", exposedRoot("ok")), "CVE-1", "HIGH", "p") }},
		{name: "not exposed", complete: true,
			host: func(h *host) {
				c := h.container("a", "web", props{model.PropExposed: false, model.PropIsRoot: true, model.PropPrivileged: true, model.PropCVEScan: "ok"})
				h.cve(c, "CVE-1", "CRITICAL", "p")
				h.secret(c, "TOKEN")
			}},
		{name: "what is absent is not known",
			host:     func(h *host) { h.container("a", "web", props{model.PropCVEScan: "ok"}) },
			warnings: []string{"reached is not known"}},
		{name: "failed scan leaves the CVE rule unjudged",
			host:     func(h *host) { h.container("a", "web", exposedRoot(model.CVEScanFailed)) },
			warnings: []string{"TOXIC-001 could not be judged for web", "vulnerability scan failed for: web"}},
		{name: "unavailable scanner",
			host:     func(h *host) { h.container("a", "web", exposedRoot(model.CVEScanUnavailable)) },
			warnings: []string{"TOXIC-001 could not be judged for web", "vulnerability scan unavailable for: web"}},
		{name: "scan state never set",
			host: func(h *host) {
				h.container("a", "web", props{model.PropExposed: true, model.PropIsRoot: true, model.PropPrivileged: false})
			},
			warnings: []string{"TOXIC-001 could not be judged for web", "vulnerability scan not run for: web"}},
		{name: "skipped scan is incomplete even when no rule needs CVEs",
			host: func(h *host) {
				h.container("b", "db", props{model.PropExposed: false, model.PropCVEScan: model.CVEScanSkipped})
				h.container("a", "api", props{model.PropExposed: false, model.PropCVEScan: model.CVEScanSkipped})
			},
			warnings: []string{"vulnerability scan skipped for: api, db"}},
		{name: "partial data that already proves the rule",
			host:     func(h *host) { h.cve(h.container("a", "web", exposedRoot("failed")), "CVE-1", "CRITICAL", "p") },
			findings: []string{"TOXIC-001:" + a},
			warnings: []string{"vulnerability scan failed for: web"}},
		{name: "partial data that does not prove it",
			host:     func(h *host) { h.cve(h.container("a", "web", exposedRoot("failed")), "CVE-1", "HIGH", "p") },
			warnings: []string{"TOXIC-001 could not be judged", "vulnerability scan failed"}},
		{name: "a collector warning", collector: []string{"could not inspect a container"},
			host:     func(h *host) { h.container("a", "web", exposedRoot("ok")) },
			warnings: []string{"could not inspect a container"}},
		{name: "one of two packages is critical", complete: true,
			host: func(h *host) {
				c := h.container("a", "web", exposedRoot("ok"))
				h.cve(c, "CVE-1", "LOW", "one")
				h.cve(c, "CVE-1", "CRITICAL", "two")
			},
			findings: []string{"TOXIC-001:" + a}},
		{name: "a mount that is harmless for this container", complete: true,
			host: func(h *host) {
				c := h.container("a", "web", exposedRoot("ok"))
				h.mount(c, "/etc", props{model.PropSensitive: true}, props{model.PropSensitive: false})
			}},
		{name: "sensitive mount, marked on the mount or on the path", complete: true,
			host: func(h *host) {
				x := h.container("a", "web", exposedRoot("ok"))
				h.mount(x, "/etc", nil, props{model.PropSensitive: true})
				y := h.container("b", "api", exposedRoot("ok"))
				h.mount(y, "/proc", props{model.PropSensitive: true}, nil)
			},
			findings: []string{"TOXIC-002:" + b, "TOXIC-002:" + a}}, // api sorts before web
		{name: "critical findings before high ones", complete: true,
			host: func(h *host) {
				x := h.container("a", "web", exposedRoot("ok"))
				h.secret(x, "TOKEN")
				y := h.container("b", "zed", props{model.PropExposed: true, model.PropIsRoot: false, model.PropPrivileged: true, model.PropCVEScan: "ok"})
				h.secret(y, "TOKEN")
			},
			findings: []string{"TOXIC-004:" + b, "TOXIC-003:" + a, "TOXIC-003:" + b}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h host
			tt.host(&h)
			_, result := Judge([]model.Scan{h.scan(tt.collector...)}, defaults(t), at)
			var ids []string
			for _, f := range result.Findings {
				ids = append(ids, f.ID)
			}
			if !slices.Equal(ids, tt.findings) {
				t.Errorf("findings = %v, want %v", ids, tt.findings)
			}
			if result.Complete != tt.complete {
				t.Errorf("Complete = %v, want %v", result.Complete, tt.complete)
			}
			ok := len(result.Warnings) == len(tt.warnings)
			for i := 0; ok && i < len(tt.warnings); i++ {
				ok = strings.Contains(result.Warnings[i], tt.warnings[i])
			}
			if !ok {
				t.Errorf("warnings = %q, want %q", result.Warnings, tt.warnings)
			}
		})
	}
}

func TestFindingPathAndDescription(t *testing.T) {
	var h host
	c := h.container("a", "web", exposedRoot("ok"))
	h.cve(c, "CVE-3", "CRITICAL", "zlib")
	h.cve(c, "CVE-1", "HIGH", "bash")
	h.cve(c, "CVE-2", "CRITICAL", "openssl")
	h.mount(c, "/var/run/docker.sock", nil, props{model.PropSensitive: true, model.PropTarget: "/sock"})
	h.secret(c, "TOKEN")
	all := true
	set := &rules.Set{Static: []rules.StaticRule{{ID: "ALL", Severity: "HIGH", Title: "t", Conditions: rules.Conditions{
		InternetExposed: &all, IsRoot: &all, SensitiveMount: &all, HasSecret: &all, MinCVESeverity: "HIGH"}}}}
	g, result := Judge([]model.Scan{h.scan()}, set, at)
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v", result.Findings)
	}
	f := result.Findings[0]
	wantPath := []string{"internet", c, "cve:CVE-2", "hostpath:lab:/var/run/docker.sock", "secret:aaaaaaaaaaaa:TOKEN"}
	if !reflect.DeepEqual(f.Path, wantPath) {
		t.Errorf("path = %v", f.Path)
	}
	want := "web is reachable from beyond this host, runs as root, has CVE-2 (CRITICAL in openssl), " +
		"mounts /var/run/docker.sock at /sock and has a secret in TOKEN."
	if f.Description != want {
		t.Errorf("description = %q", f.Description)
	}
	if !f.DetectedAt.Equal(at) || f.Severity != "HIGH" || f.RuleID != "ALL" {
		t.Errorf("finding = %+v", f)
	}
	if !slices.ContainsFunc(g.Nodes(), func(n model.Node) bool { return n.ID == model.InternetID }) {
		t.Error("the path starts at a node the graph does not hold")
	}
}
