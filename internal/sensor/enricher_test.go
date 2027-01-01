package sensor

import (
	"slices"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestBlastRadius(t *testing.T) {
	ctr := model.ContainerNodeID(idA)
	scanned := map[string]any{model.PropCVEScan: model.CVEScanOK}
	container := func(props map[string]any) model.Node {
		return model.Node{ID: ctr, Type: model.NodeContainer, Properties: props}
	}
	critical := map[string]any{model.PropSeverity: model.SeverityCritical}

	tests := []struct {
		name  string
		nodes []model.Node
		edges []model.Edge
		want  []string
	}{
		{name: "nothing wrong", nodes: []model.Node{container(scanned)}, want: []string{}},
		{
			name:  "not CVE scanned",
			nodes: []model.Node{container(map[string]any{model.PropCVEScan: model.CVEScanFailed})},
			want:  []string{TagCVEsUnknown},
		},
		{
			name: "everything",
			nodes: []model.Node{
				container(map[string]any{model.PropIsRoot: true, model.PropPrivileged: true, model.PropCVEScan: model.CVEScanOK}),
				{ID: "host:/", Type: model.NodeHostPath, Properties: map[string]any{model.PropSensitive: true}},
			},
			edges: []model.Edge{
				{From: "internet", To: ctr, Type: model.EdgeExposes},
				{From: ctr, To: "host:/", Type: model.EdgeMounts},
				{From: ctr, To: "secret:x", Type: model.EdgeHasSecret},
				{From: ctr, To: "cve:1", Type: model.EdgeHasCVE, Properties: critical},
				{From: ctr, To: "cve:1", Type: model.EdgeHasCVE, Properties: critical},
				{From: ctr, To: "cve:2", Type: model.EdgeHasCVE, Properties: critical},
				{From: ctr, To: "cve:3", Type: model.EdgeHasCVE, Properties: map[string]any{model.PropSeverity: model.SeverityHigh}},
			},
			want: []string{TagExposed, TagRoot, TagPrivileged, TagSensitiveMount, TagSecrets, "2_CRITICAL_CVES"},
		},
		{
			name: "ordinary mount",
			nodes: []model.Node{
				container(scanned),
				{ID: "host:/data", Type: model.NodeHostPath},
			},
			edges: []model.Edge{{From: ctr, To: "host:/data", Type: model.EdgeMounts}},
			want:  []string{},
		},
		{name: "absent from the scan", want: []string{TagNotScanned}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags, _ := blastRadius(tt.nodes, tt.edges)
			e := &enricher{tags: tags}
			if got := e.radius(idA); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
