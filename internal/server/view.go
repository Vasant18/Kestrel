package server

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

const maxViews = 16

// view is the merged graph of one workspace, indexed so that requests can read
// it at once. Nothing in it changes after it is built.
type view struct {
	scans      []sourceScan
	nodes      []model.Node // by type, label and id
	byID       map[string]model.Node
	byClean    map[string]string // the id as the page shows it, where that differs
	source     map[string]string // node id to source key
	out, in    map[string][]model.Edge
	containers int
}

// sourceScan is what is kept of a scan besides its nodes and edges.
type sourceScan struct {
	source   model.Source
	takenAt  time.Time
	complete bool
	warnings []string
	nodes    int
}

type cached struct {
	evaluation int64
	at         time.Time
	view       *view
}

// viewCache keeps the graph of the evaluation last asked for in each workspace,
// because building it reads and links every node.
type viewCache struct {
	mu   sync.Mutex
	byWS map[string]cached
}

func buildView(scans []model.Scan) *view {
	g := graph.Assemble(scans)
	v := &view{byID: map[string]model.Node{}, byClean: map[string]string{}, source: map[string]string{},
		out: map[string][]model.Edge{}, in: map[string][]model.Edge{}}
	for _, s := range scans {
		v.scans = append(v.scans, sourceScan{s.Source, s.TakenAt, s.Complete, s.Warnings, len(s.Nodes)})
	}
	v.nodes = g.Nodes()
	slices.SortStableFunc(v.nodes, func(a, b model.Node) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Label, b.Label))
	})
	for _, n := range v.nodes {
		v.byID[n.ID] = n
		v.source[n.ID] = g.Source(n.ID)
		if shown := strings.Map(printable, n.ID); shown != n.ID {
			v.byClean[shown] = n.ID
		}
		if n.Type == model.NodeContainer {
			v.containers++
		}
	}
	for _, e := range g.Edges() {
		v.out[e.From] = append(v.out[e.From], e)
		v.in[e.To] = append(v.in[e.To], e)
	}
	return v
}

// lookup finds a node by its id, also in the form the page was given.
func (v *view) lookup(id string) (model.Node, bool) {
	if real, ok := v.byClean[id]; ok {
		id = real
	}
	n, ok := v.byID[id]
	return n, ok
}

func (v *view) label(id string) string {
	if id == model.InternetID {
		return model.InternetLabel
	}
	if n, ok := v.byID[id]; ok && n.Label != "" {
		return n.Label
	}
	if c := model.ContainerIDFromNode(id); c != "" {
		return model.ShortID(c)
	}
	return id
}

// state is what a data request reads. The evaluation is empty, and scanned
// false, when nothing has been evaluated.
type state struct {
	e       *graph.Evaluation
	scanned bool
}

func (s *server) latest(ctx context.Context, workspace string) (state, error) {
	e, err := s.o.Store.LatestEvaluation(ctx, workspace)
	if err != nil {
		return state{}, err
	}
	if e == nil {
		return state{e: &graph.Evaluation{}}, nil
	}
	return state{e: e, scanned: true}, nil
}

// graphOf returns the graph behind an evaluation.
func (s *server) graphOf(ctx context.Context, workspace string, st state) (*view, error) {
	c := &s.views
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.byWS[workspace]; ok && st.scanned && old.evaluation == st.e.ID && old.at.Equal(st.e.TakenAt) {
		return old.view, nil
	}
	scans, err := s.o.Store.LatestScans(ctx, workspace)
	if err != nil {
		return nil, err
	}
	v := buildView(scans)
	if st.scanned {
		if c.byWS == nil {
			c.byWS = map[string]cached{}
		}
		if _, ok := c.byWS[workspace]; !ok && len(c.byWS) >= maxViews {
			delete(c.byWS, slices.Sorted(maps.Keys(c.byWS))[0])
		}
		c.byWS[workspace] = cached{st.e.ID, st.e.TakenAt, v}
	}
	return v, nil
}
