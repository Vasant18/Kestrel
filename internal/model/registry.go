package model

import (
	"fmt"
	"maps"
	"math"
	"time"
)

// Kind is the kind of value a property holds.
type Kind string

const (
	KindBool   Kind = "bool"
	KindString Kind = "string"
	KindNumber Kind = "number" // int, int64 or float64
	KindList   Kind = "list"   // []string
	KindTime   Kind = "time"   // RFC 3339 string; see FormatTime
)

var registry = map[string]Kind{}

// register adds the properties of one area. A name can have one kind only.
func register(props map[string]Kind) bool {
	for name, kind := range props {
		if old, ok := registry[name]; ok && old != kind {
			panic(fmt.Sprintf("model: property %s is both %s and %s", name, old, kind))
		}
		registry[name] = kind
	}
	return true
}

var _ = register(map[string]Kind{
	PropStub: KindBool, PropProvider: KindString, PropAccount: KindString, PropRegion: KindString,
	PropNativeType: KindString, PropStatus: KindString, PropRunning: KindBool, PropTags: KindList,
	PropCreatedAt: KindTime, PropLastUsedAt: KindTime, PropAISystem: KindBool,

	PropExposed: KindBool, PropExposureReason: KindString, PropOpenPorts: KindList, PropPublic: KindBool,
	PropPublicIP: KindString, PropPrivateIP: KindString, PropPublicEndpoint: KindBool,
	PropAllowedCIDRs: KindList, PropNetworkPolicy: KindBool, PropFlowLogs: KindBool,

	PropEncrypted: KindBool, PropCustomerKey: KindBool, PropTLSRequired: KindBool, PropMinTLS: KindNumber,
	PropLogging: KindBool, PropVersioned: KindBool, PropBackup: KindBool, PropBackupDays: KindNumber,
	PropDeletionProtection: KindBool, PropSharedOutside: KindBool, PropRotation: KindBool,
	PropRotatedAt: KindTime, PropExpiresAt: KindTime, PropPublicAccessBlock: KindBool,
	PropAnonymousAccess: KindBool, PropLocalAuth: KindBool, PropLogValidation: KindBool,
	PropAllRegions: KindBool, PropEngine: KindString, PropAutoUpdate: KindBool, PropDataScan: KindString,

	PropIdentityKind: KindString, PropAdmin: KindBool, PropEscalates: KindBool, PropEscalation: KindList,
	PropMFA: KindBool, PropConsoleAccess: KindBool, PropExternal: KindBool, PropActive: KindBool,
	PropKeyID: KindString, PropFederatedSubjects: KindList, PropOIDCSubjects: KindList,
	PropCloudIdentity: KindString, PropUnusedDays: KindNumber, PropAssumableByAnyone: KindBool,

	PropSignInName: KindString, PropMetadataReachable: KindBool,
	PropInstanceID: KindString, PropEndpoint: KindString,

	PropContainerID: KindString, PropContainerIDs: KindList, PropImage: KindString, PropImageID: KindString, PropImages: KindList,
	PropUser: KindString, PropIsRoot: KindBool, PropPrivileged: KindBool, PropHostNetwork: KindBool,
	PropHostPID: KindBool, PropPublishedPorts: KindList, PropSourceRepo: KindString,

	PropCVEScan: KindString, PropCVEScanError: KindString, PropSeverity: KindString, PropTitle: KindString,
	PropPackage: KindString, PropVersion: KindString, PropFixedVersion: KindString, PropExploited: KindBool,
	PropOS: KindString, PropScanTarget: KindString, PropScanTargetAt: KindTime,

	PropSensitive: KindBool, PropReason: KindString, PropTarget: KindString, PropReadWrite: KindBool,

	PropEnvName: KindString, PropFile: KindString, PropLine: KindNumber, PropCategory: KindString,
	PropCount: KindNumber, PropObjects: KindNumber, PropExample: KindString,

	PropPorts: KindList, PropScope: KindString, PropConditional: KindBool, PropCondition: KindString,
	PropAllOf: KindString, PropVia: KindString,
})

// PropertyKind returns the kind of a registered property.
func PropertyKind(name string) (Kind, bool) {
	k, ok := registry[name]
	return k, ok
}

// Properties returns every registered property and its kind.
func Properties() map[string]Kind { return maps.Clone(registry) }

// CheckProperties refuses a property that is not registered or whose value is
// not of its kind. Values may be as a collector sets them or as JSON gives them.
func CheckProperties(p map[string]any) error {
	for name, v := range p {
		kind, ok := registry[name]
		if !ok {
			return fmt.Errorf("property %.64q is not known", name)
		}
		if !holds(kind, v) {
			return fmt.Errorf("property %s is not a %s", name, kind)
		}
	}
	return nil
}

func holds(kind Kind, v any) bool {
	switch kind {
	case KindBool:
		_, ok := v.(bool)
		return ok
	case KindString:
		_, ok := v.(string)
		return ok
	case KindNumber:
		_, ok := number(v)
		return ok
	case KindTime:
		s, ok := v.(string)
		if !ok {
			return false
		}
		_, err := time.Parse(time.RFC3339, s)
		return err == nil
	case KindList:
		switch l := v.(type) {
		case []string:
			return true
		case []any:
			for _, e := range l {
				if _, ok := e.(string); !ok {
					return false
				}
			}
			return true
		}
	}
	return false
}

var nodeTypes = map[NodeType]bool{
	NodeInternet: true, NodeAccount: true, NodeNetwork: true, NodeFirewall: true, NodeLoadBalancer: true,
	NodeMachine: true, NodeContainer: true, NodeWorkload: true, NodeFunction: true, NodeCluster: true,
	NodeNamespace: true, NodeImage: true, NodeRegistry: true, NodeIdentity: true, NodeAccessKey: true,
	NodeBucket: true, NodeDatabase: true, NodeDisk: true, NodeSnapshot: true, NodeSecretStore: true,
	NodeKey: true, NodeQueue: true, NodeAIService: true, NodeCVE: true, NodeSecret: true, NodeHostPath: true,
	NodeDataClass: true, NodeRepository: true, NodeCodeIssue: true,
}

var edgeTypes = map[EdgeType]bool{
	EdgeExposes: true, EdgeRoutesTo: true, EdgeRunsAs: true, EdgeCanAssume: true, EdgeCanRead: true,
	EdgeCanWrite: true, EdgeControls: true, EdgeRunsOn: true, EdgeCanEscape: true, EdgeContains: true,
	EdgeUsesImage: true, EdgeBuiltFrom: true, EdgeHoldsData: true, EdgeHasCVE: true, EdgeHasSecret: true,
	EdgeHasIssue: true, EdgeMounts: true, EdgeHasKey: true, EdgeOpensSecret: true, EdgeUsesKey: true,
}

func KnownNodeType(t NodeType) bool { return nodeTypes[t] }
func KnownEdgeType(t EdgeType) bool { return edgeTypes[t] }

// The readers below return the zero value when the property is absent or of
// another kind. Use the Known forms where absent has to be told from false.

func Bool(p map[string]any, key string) bool {
	b, _ := p[key].(bool)
	return b
}

func KnownBool(p map[string]any, key string) (value, known bool) {
	value, known = p[key].(bool)
	return value, known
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

func Number(p map[string]any, key string) (float64, bool) { return number(p[key]) }

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	}
	return 0, false
}

func Time(p map[string]any, key string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, String(p, key))
	return t, err == nil
}

func FormatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }
