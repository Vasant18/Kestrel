// Package model holds the types shared by every part of Kestrel.
package model

import (
	"context"
	"time"
)

type NodeType string

const (
	NodeInternet     NodeType = "INTERNET"
	NodeAccount      NodeType = "ACCOUNT" // account, subscription or project
	NodeNetwork      NodeType = "NETWORK"
	NodeFirewall     NodeType = "FIREWALL"
	NodeLoadBalancer NodeType = "LOAD_BALANCER" // also gateways and ingresses
	NodeMachine      NodeType = "MACHINE"       // cloud machine, host or cluster node
	NodeContainer    NodeType = "CONTAINER"     // a Docker container
	NodeWorkload     NodeType = "WORKLOAD"      // Kubernetes and managed container services
	NodeFunction     NodeType = "FUNCTION"      // also app services
	NodeCluster      NodeType = "CLUSTER"
	NodeNamespace    NodeType = "NAMESPACE"
	NodeImage        NodeType = "IMAGE"
	NodeRegistry     NodeType = "REGISTRY"
	NodeIdentity     NodeType = "IDENTITY" // see the IdentityKind values
	NodeAccessKey    NodeType = "ACCESS_KEY"
	NodeBucket       NodeType = "BUCKET"
	NodeDatabase     NodeType = "DATABASE"
	NodeDisk         NodeType = "DISK"
	NodeSnapshot     NodeType = "SNAPSHOT"
	NodeSecretStore  NodeType = "SECRET_STORE"
	NodeKey          NodeType = "KEY"
	NodeQueue        NodeType = "QUEUE"
	NodeAIService    NodeType = "AI_SERVICE"
	NodeCVE          NodeType = "CVE"
	NodeSecret       NodeType = "SECRET"
	NodeHostPath     NodeType = "HOST_PATH"
	NodeDataClass    NodeType = "DATA_CLASS"
	NodeRepository   NodeType = "REPOSITORY"
	NodeCodeIssue    NodeType = "CODE_ISSUE"
)

type EdgeType string

const (
	EdgeExposes     EdgeType = "EXPOSES"    // reachable from outside
	EdgeRoutesTo    EdgeType = "ROUTES_TO"  // a load balancer sends traffic on
	EdgeRunsAs      EdgeType = "RUNS_AS"    // holds this identity
	EdgeCanAssume   EdgeType = "CAN_ASSUME" // can become this identity
	EdgeCanRead     EdgeType = "CAN_READ"
	EdgeCanWrite    EdgeType = "CAN_WRITE"
	EdgeControls    EdgeType = "CONTROLS" // can administer an account or cluster
	EdgeRunsOn      EdgeType = "RUNS_ON"
	EdgeCanEscape   EdgeType = "CAN_ESCAPE" // can take over the machine it runs on
	EdgeContains    EdgeType = "CONTAINS"
	EdgeUsesImage   EdgeType = "USES_IMAGE"
	EdgeBuiltFrom   EdgeType = "BUILT_FROM"
	EdgeHoldsData   EdgeType = "HOLDS_DATA"
	EdgeHasCVE      EdgeType = "HAS_CVE"
	EdgeHasSecret   EdgeType = "HAS_SECRET"
	EdgeHasIssue    EdgeType = "HAS_ISSUE"
	EdgeMounts      EdgeType = "MOUNTS"
	EdgeHasKey      EdgeType = "HAS_KEY"      // an identity has an access key
	EdgeOpensSecret EdgeType = "OPENS_SECRET" // a found secret is a key of this identity
	EdgeUsesKey     EdgeType = "USES_KEY"     // encrypted with this key
)

// Node is a resource, an identity, a weakness or a class of data. A property
// that is absent is unknown, which is not the same as false or empty.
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
	ID            string              `json:"id"`
	RuleID        string              `json:"rule_id"`
	Severity      string              `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	Title         string              `json:"title"`
	Description   string              `json:"description"`
	Path          []string            `json:"path"`               // Ordered Node IDs forming the attack path
	Evidence      []string            `json:"evidence,omitempty"` // Node IDs of the weaknesses along the path
	Category      string              `json:"category,omitempty"`
	Resource      string              `json:"resource,omitempty"` // Node ID of what has to be fixed
	ResourceLabel string              `json:"resource_label,omitempty"`
	ResourceType  NodeType            `json:"resource_type,omitempty"`
	Source        string              `json:"source,omitempty"` // Key of the source that saw the resource
	Fix           string              `json:"fix,omitempty"`
	Controls      map[string][]string `json:"controls,omitempty"`    // Framework to control ids
	Conditional   bool                `json:"conditional,omitempty"` // Holds only if a policy condition is met
	Accepted      string              `json:"accepted,omitempty"`    // The reason given in an exception
	FirstSeen     time.Time           `json:"first_seen,omitzero"`
	DetectedAt    time.Time           `json:"detected_at"`
}

// Check counts how one rule was judged. It feeds the compliance report.
type Check struct {
	RuleID   string `json:"rule_id"`
	Passed   int    `json:"passed"`
	Failed   int    `json:"failed"`
	Unknown  int    `json:"unknown"`
	Accepted int    `json:"accepted"`
}

// Kinds of runtime event. An empty kind is a program start.
const (
	EventExec    = "exec"
	EventConnect = "connect"
	EventFile    = "file"
)

type RuntimeEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Kind          string    `json:"kind,omitempty"`
	PID           uint32    `json:"pid"`
	PPID          uint32    `json:"ppid"`
	UID           uint32    `json:"uid"`
	CgroupID      uint64    `json:"cgroup_id"`
	Comm          string    `json:"comm"`
	Filename      string    `json:"filename"`          // program started or file opened
	Address       string    `json:"address,omitempty"` // connected to
	Port          uint16    `json:"port,omitempty"`
	ContainerID   string    `json:"container_id,omitempty"`
	ContainerName string    `json:"container_name,omitempty"`
}

// ActivityEvent is one entry of a cloud or cluster audit log. Request and
// response bodies are not kept. A nil pointer means the log did not say.
type ActivityEvent struct {
	ID            string    `json:"id"`
	Provider      string    `json:"provider"`
	Account       string    `json:"account"`
	Region        string    `json:"region,omitempty"`
	Action        string    `json:"action"` // "<service>:<operation>" as the provider names them
	Actor         string    `json:"actor"`  // the node id of the identity where it can be built, else the name
	ActorKind     string    `json:"actor_kind,omitempty"`
	SourceAddress string    `json:"source_address,omitempty"`
	UserAgent     string    `json:"user_agent,omitempty"`
	Target        string    `json:"target,omitempty"`
	Time          time.Time `json:"time"`
	Succeeded     *bool     `json:"succeeded,omitempty"`
	MFA           *bool     `json:"mfa,omitempty"`
	Root          *bool     `json:"root,omitempty"`
	Anonymous     *bool     `json:"anonymous,omitempty"`
}

// EnrichedAlert is a runtime or activity event that matched a rule. Activity is
// nil for a runtime alert.
type EnrichedAlert struct {
	RuleID      string         `json:"rule_id"`
	Severity    string         `json:"severity"`
	Message     string         `json:"message"`
	Event       RuntimeEvent   `json:"event"`
	Activity    *ActivityEvent `json:"activity,omitempty"`
	Source      string         `json:"source,omitempty"`
	Action      string         `json:"action,omitempty"` // what Kestrel did: "killed", or why not
	BlastRadius []string       `json:"blast_radius"`     // e.g. ["INTERNET_EXPOSED", "ROOT", "2_CRITICAL_CVES"]
}

// Collector reads one source. What it could not read is a warning in the scan; an
// error means there is no scan.
type Collector interface {
	Scan(ctx context.Context) (*Scan, error)
}

// Notifier delivers findings and alerts.
type Notifier interface {
	SendFindings(ctx context.Context, findings []Finding) error
	SendAlert(ctx context.Context, alert EnrichedAlert) error
}
