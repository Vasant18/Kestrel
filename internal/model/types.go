// Package model holds the types shared by every part of Kestrel.
package model

import (
	"context"
	"time"
)

type NodeType string

const (
	NodeInternet  NodeType = "INTERNET"
	NodeContainer NodeType = "CONTAINER"
	NodeCVE       NodeType = "CVE"
	NodeHostPath  NodeType = "HOST_PATH"
	NodeSecret    NodeType = "SECRET"
)

type EdgeType string

const (
	EdgeExposes   EdgeType = "EXPOSES"
	EdgeHasCVE    EdgeType = "HAS_CVE"
	EdgeMounts    EdgeType = "MOUNTS"
	EdgeHasSecret EdgeType = "HAS_SECRET"
)

type Node struct {
	ID         string         `json:"id"`
	Type       NodeType       `json:"type"`
	Label      string         `json:"label"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Edge struct {
	From       string         `json:"from"`
	To         string         `json:"to"`
	Type       EdgeType       `json:"type"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Finding struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	Severity    string    `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Path        []string  `json:"path"` // Ordered Node IDs forming the attack path
	DetectedAt  time.Time `json:"detected_at"`
}

type RuntimeEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	PID           uint32    `json:"pid"`
	PPID          uint32    `json:"ppid"`
	UID           uint32    `json:"uid"`
	CgroupID      uint64    `json:"cgroup_id"`
	Comm          string    `json:"comm"`
	Filename      string    `json:"filename"`
	ContainerID   string    `json:"container_id,omitempty"`
	ContainerName string    `json:"container_name,omitempty"`
}

type EnrichedAlert struct {
	RuleID      string       `json:"rule_id"`
	Severity    string       `json:"severity"`
	Message     string       `json:"message"`
	Event       RuntimeEvent `json:"event"`
	BlastRadius []string     `json:"blast_radius"` // e.g. ["INTERNET_EXPOSED", "ROOT", "2_CRITICAL_CVES"]
}

// Collector turns one source into graph nodes and edges.
type Collector interface {
	Collect(ctx context.Context) ([]Node, []Edge, error)
}

// Notifier delivers findings and alerts.
type Notifier interface {
	SendFindings(ctx context.Context, findings []Finding) error
	SendAlert(ctx context.Context, alert EnrichedAlert) error
}
