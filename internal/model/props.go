package model

import "strings"

const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityUnknown  = "UNKNOWN"
)

// SeverityRank orders severities; a higher rank is worse.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// Node IDs.
const InternetID = "internet"

const InternetLabel = "Network (beyond this host)"

func ContainerNodeID(id string) string { return "container:" + id }
func CVENodeID(id string) string       { return "cve:" + id }
func HostPathNodeID(p string) string   { return "hostpath:" + p }
func SecretNodeID(containerID, name string) string {
	return "secret:" + ShortID(containerID) + ":" + name
}

// ContainerIDFromNode returns the container id of a container node id, or "".
func ContainerIDFromNode(nodeID string) string {
	id, ok := strings.CutPrefix(nodeID, "container:")
	if !ok {
		return ""
	}
	return id
}

func ShortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// Property names. Values that are read back from storage arrive as the types
// encoding/json produces, so read them with Bool, String and Strings.
const (
	// Container nodes.
	PropContainerID    = "container_id"     // string, full id
	PropImage          = "image"            // string, the reference it was started from
	PropImageID        = "image_id"         // string, sha256:...
	PropUser           = "user"             // string
	PropIsRoot         = "is_root"          // bool
	PropPrivileged     = "privileged"       // bool
	PropHostNetwork    = "host_network"     // bool
	PropExposed        = "internet_exposed" // bool
	PropExposureReason = "exposure_reason"  // string
	PropPublishedPorts = "published_ports"  // []string, "0.0.0.0:8081->80/tcp"
	PropCVEScan        = "cve_scan"         // one of the CVEScan values
	PropCVEScanError   = "cve_scan_error"   // string

	// CVE nodes and HAS_CVE edges.
	PropSeverity     = "severity"      // string
	PropTitle        = "title"         // string
	PropPackage      = "package"       // string
	PropVersion      = "version"       // string
	PropFixedVersion = "fixed_version" // string

	// Host path nodes and MOUNTS edges.
	PropSensitive = "sensitive"  // bool
	PropReason    = "reason"     // string
	PropTarget    = "target"     // string, path inside the container
	PropReadWrite = "read_write" // bool

	// Secret nodes.
	PropEnvName = "env_name" // string

	// EXPOSES edges.
	PropPorts = "ports" // []string
)

const (
	CVEScanOK          = "ok"
	CVEScanFailed      = "failed"
	CVEScanUnavailable = "unavailable"
	CVEScanSkipped     = "skipped"
)

func Bool(p map[string]any, key string) bool {
	b, _ := p[key].(bool)
	return b
}

func String(p map[string]any, key string) string {
	s, _ := p[key].(string)
	return s
}

func Strings(p map[string]any, key string) []string {
	switch v := p[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
