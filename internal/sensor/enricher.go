package sensor

import (
	"context"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Store is what the sensor needs from storage.
type Store interface {
	// Latest returns the newest scans, merged and linked. A zero time means
	// there is none.
	Latest(ctx context.Context) (takenAt time.Time, nodes []model.Node, edges []model.Edge, err error)
	SaveAlert(ctx context.Context, alert model.EnrichedAlert) error
}

// enricher holds the blast radius of each container in the newest scan.
type enricher struct {
	store Store

	mu    sync.RWMutex
	taken time.Time
	tags  map[string][]string // by container id
	names map[string]string   // of the containers of workloads
}

func (e *enricher) refresh(ctx context.Context) error {
	taken, nodes, edges, err := e.store.Latest(ctx)
	if err != nil {
		return err
	}
	tags, names := blastRadius(nodes, edges)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.taken, e.tags, e.names = taken, tags, names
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

// name is the workload of a container, for where there is no Docker to ask.
func (e *enricher) name(containerID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.names[containerID]
}
