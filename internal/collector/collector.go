// Package collector turns Docker and Trivy data into graph nodes and edges.
package collector

import (
	"context"
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Warner reports what the last Collect could not look at. A scan with any such
// warning is not complete.
type Warner interface {
	Warnings() []string
}

// Gather runs a collector and returns what it saw and what it could not see.
func Gather(ctx context.Context, c model.Collector) ([]model.Node, []model.Edge, []string, error) {
	nodes, edges, err := c.Collect(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	var warnings []string
	if w, ok := c.(Warner); ok {
		warnings = w.Warnings()
	}
	return nodes, edges, warnings, nil
}

// set holds nodes once each, in the order first added, and their edges.
type set struct {
	nodes []model.Node
	index map[string]int
	edges []model.Edge
}

func newSet() *set { return &set{index: map[string]int{}} }

// add stores a node unless its id is known, and returns the stored one.
func (s *set) add(n model.Node) model.Node {
	if i, ok := s.index[n.ID]; ok {
		return s.nodes[i]
	}
	s.index[n.ID] = len(s.nodes)
	s.nodes = append(s.nodes, n)
	return n
}

// short keeps text from outside to one bounded line.
func short(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}

func clone(s []string) []string { return slices.Clone(s) }
