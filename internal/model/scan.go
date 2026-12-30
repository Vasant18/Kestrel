package model

import (
	"maps"
	"strings"
	"time"
)

// Kinds of source.
const (
	SourceDocker     = "docker"
	SourceHost       = "host"
	SourceKubernetes = "kubernetes"
	SourceAWS        = "aws"
	SourceAzure      = "azure"
	SourceGCP        = "gcp"
	SourceCode       = "code"
	SourceImage      = "image"
)

var SourceKinds = []string{SourceDocker, SourceHost, SourceKubernetes, SourceAWS, SourceAzure, SourceGCP, SourceCode, SourceImage}

// Source is one thing that is scanned with one credential.
type Source struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"` // account number, subscription, project, cluster, host or repository
	Label string `json:"label"`
}

func (s Source) Key() string { return s.Kind + ":" + s.ID }

// Owns reports whether what this source says about a node counts. Ids that any
// source may use are owned by all.
func (s Source) Owns(nodeID string) bool {
	kind := ResourceKind(nodeID)
	return kind == "" || kind == s.Kind || kind == SourceHost && s.Kind == SourceDocker
}

// ParseSourceKey splits a key made by Key.
func ParseSourceKey(key string) (Source, bool) {
	kind, id, ok := strings.Cut(key, ":")
	if !ok || id == "" {
		return Source{}, false
	}
	for _, k := range SourceKinds {
		if k == kind {
			return Source{Kind: kind, ID: id, Label: id}, true
		}
	}
	return Source{}, false
}

// Scan is what one collector saw in one source. Any warning means something was
// not seen, so a scan with one is not complete.
type Scan struct {
	Source   Source    `json:"source"`
	TakenAt  time.Time `json:"taken_at"`
	Complete bool      `json:"complete"`
	Warnings []string  `json:"warnings"`
	Nodes    []Node    `json:"nodes"`
	Edges    []Edge    `json:"edges"`
}

// Builder gathers the nodes and edges of one scan. Nodes are kept in the order
// they were first added. It is not safe for concurrent use.
type Builder struct {
	nodes []Node
	index map[string]int
	edges []Edge
}

func NewBuilder() *Builder { return &Builder{index: map[string]int{}} }

// Add stores a node. When the id is known its properties are added to the stored
// ones, and a stub never replaces anything.
func (b *Builder) Add(n Node) {
	i, ok := b.index[n.ID]
	if !ok {
		b.index[n.ID] = len(b.nodes)
		n.Properties = maps.Clone(n.Properties)
		if n.Properties == nil {
			n.Properties = map[string]any{}
		}
		b.nodes = append(b.nodes, n)
		return
	}
	old := &b.nodes[i]
	if Bool(n.Properties, PropStub) {
		return
	}
	if Bool(old.Properties, PropStub) {
		delete(old.Properties, PropStub)
		old.Label, old.Type = n.Label, n.Type
	}
	maps.Copy(old.Properties, n.Properties)
}

// Set adds one property to a stored node. It reports whether the node exists.
func (b *Builder) Set(id, property string, value any) bool {
	i, ok := b.index[id]
	if ok {
		b.nodes[i].Properties[property] = value
	}
	return ok
}

// Node returns a stored node. Its properties are shared: change them with Set.
func (b *Builder) Node(id string) (Node, bool) {
	i, ok := b.index[id]
	if !ok {
		return Node{}, false
	}
	return b.nodes[i], true
}

func (b *Builder) Link(from string, t EdgeType, to string, properties map[string]any) {
	b.edges = append(b.edges, Edge{From: from, To: to, Type: t, Properties: properties})
}

func (b *Builder) Nodes() []Node { return b.nodes }
func (b *Builder) Edges() []Edge { return b.edges }

// Scan returns the result. warnings decides whether it is complete.
func (b *Builder) Scan(source Source, at time.Time, warnings []string) *Scan {
	return &Scan{Source: source, TakenAt: at.UTC(), Complete: len(warnings) == 0, Warnings: warnings, Nodes: b.nodes, Edges: b.edges}
}
