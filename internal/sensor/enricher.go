package sensor

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Store is what the sensor needs from storage.
type Store interface {
	// Latest returns the newest scan. A zero time means there is none.
	Latest(ctx context.Context) (takenAt time.Time, nodes []model.Node, edges []model.Edge, err error)
	SaveAlert(ctx context.Context, alert model.EnrichedAlert) error
}

// Blast radius tags.
const (
	TagExposed        = "INTERNET_EXPOSED"
	TagRoot           = "ROOT"
	TagPrivileged     = "PRIVILEGED"
	TagSensitiveMount = "SENSITIVE_MOUNT"
	TagSecrets        = "SECRETS_IN_ENV"
	TagCVEsUnknown    = "CVES_UNKNOWN"
	TagNotScanned     = "NOT_IN_LAST_SCAN"
	tagCriticalCVEs   = "%d_CRITICAL_CVES"
)

// enricher holds the blast radius of each container in the newest scan.
type enricher struct {
	store Store

	mu    sync.RWMutex
	taken time.Time
	tags  map[string][]string // by container id
}

func (e *enricher) refresh(ctx context.Context) error {
	taken, nodes, edges, err := e.store.Latest(ctx)
	if err != nil {
		return err
	}
	tags := blastRadius(nodes, edges)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.taken, e.tags = taken, tags
	return nil
}

func (e *enricher) scanned() time.Time {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.taken
}

func (e *enricher) radius(containerID string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	tags, ok := e.tags[containerID]
	if !ok {
		return []string{TagNotScanned}
	}
	return append([]string{}, tags...)
}

func blastRadius(nodes []model.Node, edges []model.Edge) map[string][]string {
	sensitiveNode := map[string]bool{}
	for _, n := range nodes {
		if n.Type == model.NodeHostPath && model.Bool(n.Properties, model.PropSensitive) {
			sensitiveNode[n.ID] = true
		}
	}
	exposed := map[string]bool{}
	mounted := map[string]bool{}
	secrets := map[string]bool{}
	critical := map[string]map[string]bool{} // container node -> CVE nodes
	for _, e := range edges {
		switch e.Type {
		case model.EdgeExposes:
			exposed[e.To] = true
		case model.EdgeMounts:
			if model.Bool(e.Properties, model.PropSensitive) || sensitiveNode[e.To] {
				mounted[e.From] = true
			}
		case model.EdgeHasSecret:
			secrets[e.From] = true
		case model.EdgeHasCVE:
			if model.String(e.Properties, model.PropSeverity) == model.SeverityCritical {
				if critical[e.From] == nil {
					critical[e.From] = map[string]bool{}
				}
				critical[e.From][e.To] = true
			}
		}
	}

	out := map[string][]string{}
	for _, n := range nodes {
		id := model.ContainerIDFromNode(n.ID)
		if n.Type != model.NodeContainer || id == "" {
			continue
		}
		tags := []string{}
		add := func(on bool, tag string) {
			if on {
				tags = append(tags, tag)
			}
		}
		add(exposed[n.ID] || model.Bool(n.Properties, model.PropExposed), TagExposed)
		add(model.Bool(n.Properties, model.PropIsRoot), TagRoot)
		add(model.Bool(n.Properties, model.PropPrivileged), TagPrivileged)
		add(mounted[n.ID], TagSensitiveMount)
		add(secrets[n.ID], TagSecrets)
		add(len(critical[n.ID]) > 0, fmt.Sprintf(tagCriticalCVEs, len(critical[n.ID])))
		add(model.String(n.Properties, model.PropCVEScan) != model.CVEScanOK, TagCVEsUnknown)
		out[id] = tags
	}
	return out
}
