package azure

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// hostKind says which of the cloud's hosts an operation may go to.
type hostKind int

const (
	hostARM      hostKind = iota // the cloud's resource manager
	hostLogin                    // the cloud's sign-in service
	hostBlob                     // the blob service of one storage account
	hostInstance                 // the metadata service of an Azure machine
	hostIdentity                 // the identity endpoint App Service puts on loopback
)

type operation struct {
	permission string // an Azure action; "" for signing in
	use        string
	optional   string // the flag that needs it
	data       bool   // the permission is a data action
	host       hostKind
	// path is matched segment by segment, without regard to case: * is one
	// segment and ** is one or more.
	path string
}

const (
	subPath   = "/subscriptions/*"
	providers = subPath + "/providers/"

	opSignIn       = "signin.token"
	opIdentity     = "signin.managedIdentity"
	opAppIdentity  = "signin.appIdentity"
	opSampleBlobs  = "Microsoft.Storage/blobs/list"
	opSampleBlob   = "Microsoft.Storage/blobs/read"
	opSubscription = "Microsoft.Resources/subscriptions/get"
)

func list(permission, use, path string) operation {
	return operation{permission: permission, use: use, path: path}
}

// operations is every request this package may send. The gate checks each
// request against it, and the permissions and the role are made from it.
var operations = map[string]operation{
	opSignIn:      {use: "sign in", host: hostLogin, path: "/*/oauth2/v2.0/token"},
	opIdentity:    {use: "sign in as the machine's identity", host: hostInstance, path: "/metadata/identity/oauth2/token"},
	opAppIdentity: {use: "sign in as the app's identity", host: hostIdentity, path: "**"},

	"Microsoft.Resources/subscriptions/list": list("Microsoft.Resources/subscriptions/read", "find the subscriptions", "/subscriptions"),
	opSubscription:                           list("Microsoft.Resources/subscriptions/read", "name the subscription", subPath),

	"Microsoft.Compute/virtualMachines/list":         list("Microsoft.Compute/virtualMachines/read", "virtual machines", providers+"Microsoft.Compute/virtualMachines"),
	"Microsoft.Compute/virtualMachineScaleSets/list": list("Microsoft.Compute/virtualMachineScaleSets/read", "scale sets", providers+"Microsoft.Compute/virtualMachineScaleSets"),
	"Microsoft.Compute/disks/list":                   list("Microsoft.Compute/disks/read", "disks", providers+"Microsoft.Compute/disks"),
	"Microsoft.Compute/snapshots/list":               list("Microsoft.Compute/snapshots/read", "disk snapshots", providers+"Microsoft.Compute/snapshots"),

	"Microsoft.Network/networkInterfaces/list":        list("Microsoft.Network/networkInterfaces/read", "addresses of machines", providers+"Microsoft.Network/networkInterfaces"),
	"Microsoft.Network/publicIPAddresses/list":        list("Microsoft.Network/publicIPAddresses/read", "public addresses", providers+"Microsoft.Network/publicIPAddresses"),
	"Microsoft.Network/networkSecurityGroups/list":    list("Microsoft.Network/networkSecurityGroups/read", "firewall rules", providers+"Microsoft.Network/networkSecurityGroups"),
	"Microsoft.Network/virtualNetworks/list":          list("Microsoft.Network/virtualNetworks/read", "networks and subnets", providers+"Microsoft.Network/virtualNetworks"),
	"Microsoft.Network/loadBalancers/list":            list("Microsoft.Network/loadBalancers/read", "load balancers", providers+"Microsoft.Network/loadBalancers"),
	"Microsoft.Network/applicationGateways/list":      list("Microsoft.Network/applicationGateways/read", "application gateways", providers+"Microsoft.Network/applicationGateways"),
	"Microsoft.Network/networkWatchers/list":          list("Microsoft.Network/networkWatchers/read", "find flow logs", providers+"Microsoft.Network/networkWatchers"),
	"Microsoft.Network/networkWatchers/flowLogs/list": list("Microsoft.Network/networkWatchers/flowLogs/read", "flow logs", subPath+"/resourceGroups/*/providers/Microsoft.Network/networkWatchers/*/flowLogs"),

	"Microsoft.Storage/storageAccounts/list": list("Microsoft.Storage/storageAccounts/read", "storage accounts", providers+"Microsoft.Storage/storageAccounts"),
	"Microsoft.Storage/blobServices/get":     list("Microsoft.Storage/storageAccounts/blobServices/read", "soft delete and versions", "**/providers/Microsoft.Storage/storageAccounts/*/blobServices/default"),
	"Microsoft.Storage/blobContainers/list":  list("Microsoft.Storage/storageAccounts/blobServices/containers/read", "containers and their public access", "**/providers/Microsoft.Storage/storageAccounts/*/blobServices/default/containers"),
	opSampleBlobs:                            {permission: "Microsoft.Storage/storageAccounts/blobServices/containers/read", use: "list blobs to sample", optional: "--sample-data", host: hostBlob, path: "/*"},
	opSampleBlob:                             {permission: "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", use: "read the start of sampled blobs", optional: "--sample-data", data: true, host: hostBlob, path: "/*/**"},
	"Microsoft.Sql/servers/list":             list("Microsoft.Sql/servers/read", "SQL servers", providers+"Microsoft.Sql/servers"),
	"Microsoft.Sql/firewallRules/list":       list("Microsoft.Sql/servers/firewallRules/read", "who may connect", "**/providers/Microsoft.Sql/servers/*/firewallRules"),
	"Microsoft.Sql/encryptionProtector/get":  list("Microsoft.Sql/servers/encryptionProtector/read", "whose key encrypts", "**/providers/Microsoft.Sql/servers/*/encryptionProtector/current"),
	"Microsoft.Sql/administrators/list":      list("Microsoft.Sql/servers/administrators/read", "Entra administrators", "**/providers/Microsoft.Sql/servers/*/administrators"),
	"Microsoft.Sql/auditingSettings/get":     list("Microsoft.Sql/servers/auditingSettings/read", "auditing", "**/providers/Microsoft.Sql/servers/*/auditingSettings/default"),
	"Microsoft.Sql/databases/list":           list("Microsoft.Sql/servers/databases/read", "databases", "**/providers/Microsoft.Sql/servers/*/databases"),
	"Microsoft.Sql/transparentDataEncryption/get": list("Microsoft.Sql/servers/databases/transparentDataEncryption/read", "encryption of databases",
		"**/providers/Microsoft.Sql/servers/*/databases/*/transparentDataEncryption/current"),

	"Microsoft.DBforPostgreSQL/flexibleServers/list":   list("Microsoft.DBforPostgreSQL/flexibleServers/read", "PostgreSQL servers", providers+"Microsoft.DBforPostgreSQL/flexibleServers"),
	"Microsoft.DBforPostgreSQL/firewallRules/list":     list("Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read", "who may connect", "**/providers/Microsoft.DBforPostgreSQL/flexibleServers/*/firewallRules"),
	"Microsoft.DBforPostgreSQL/administrators/list":    list("Microsoft.DBforPostgreSQL/flexibleServers/administrators/read", "Entra administrators", "**/providers/Microsoft.DBforPostgreSQL/flexibleServers/*/administrators"),
	"Microsoft.DBforPostgreSQL/configurations/get":     list("Microsoft.DBforPostgreSQL/flexibleServers/configurations/read", "TLS settings", "**/providers/Microsoft.DBforPostgreSQL/flexibleServers/*/configurations/*"),
	"Microsoft.DBforMySQL/flexibleServers/list":        list("Microsoft.DBforMySQL/flexibleServers/read", "MySQL servers", providers+"Microsoft.DBforMySQL/flexibleServers"),
	"Microsoft.DBforMySQL/firewallRules/list":          list("Microsoft.DBforMySQL/flexibleServers/firewallRules/read", "who may connect", "**/providers/Microsoft.DBforMySQL/flexibleServers/*/firewallRules"),
	"Microsoft.DBforMySQL/configurations/get":          list("Microsoft.DBforMySQL/flexibleServers/configurations/read", "TLS settings", "**/providers/Microsoft.DBforMySQL/flexibleServers/*/configurations/*"),
	"Microsoft.DocumentDB/databaseAccounts/list":       list("Microsoft.DocumentDB/databaseAccounts/read", "Cosmos DB accounts", providers+"Microsoft.DocumentDB/databaseAccounts"),
	"Microsoft.KeyVault/vaults/list":                   list("Microsoft.KeyVault/vaults/read", "key vaults", providers+"Microsoft.KeyVault/vaults"),
	"Microsoft.KeyVault/vaults/get":                    list("Microsoft.KeyVault/vaults/read", "settings of each vault", subPath+"/resourceGroups/*/providers/Microsoft.KeyVault/vaults/*"),
	"Microsoft.Web/sites/list":                         list("Microsoft.Web/sites/read", "web and function apps", providers+"Microsoft.Web/sites"),
	"Microsoft.Web/sites/config/web/get":               list("Microsoft.Web/sites/config/read", "TLS, FTP and debugging of apps", "**/providers/Microsoft.Web/sites/*/config/web"),
	"Microsoft.App/containerApps/list":                 list("Microsoft.App/containerApps/read", "container apps", providers+"Microsoft.App/containerApps"),
	"Microsoft.App/managedEnvironments/list":           list("Microsoft.App/managedEnvironments/read", "whether an environment is internal", providers+"Microsoft.App/managedEnvironments"),
	"Microsoft.ContainerInstance/containerGroups/list": list("Microsoft.ContainerInstance/containerGroups/read", "container instances", providers+"Microsoft.ContainerInstance/containerGroups"),
	"Microsoft.ContainerService/managedClusters/list":  list("Microsoft.ContainerService/managedClusters/read", "Kubernetes clusters", providers+"Microsoft.ContainerService/managedClusters"),
	"Microsoft.ContainerRegistry/registries/list":      list("Microsoft.ContainerRegistry/registries/read", "container registries", providers+"Microsoft.ContainerRegistry/registries"),

	"Microsoft.ManagedIdentity/userAssignedIdentities/list": list("Microsoft.ManagedIdentity/userAssignedIdentities/read", "managed identities", providers+"Microsoft.ManagedIdentity/userAssignedIdentities"),
	"Microsoft.ManagedIdentity/federatedIdentityCredentials/list": list("Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read", "who else may use a managed identity",
		"**/providers/Microsoft.ManagedIdentity/userAssignedIdentities/*/federatedIdentityCredentials"),
	"Microsoft.Authorization/roleAssignments/list": list("Microsoft.Authorization/roleAssignments/read", "who holds which role", providers+"Microsoft.Authorization/roleAssignments"),
	"Microsoft.Authorization/roleDefinitions/list": list("Microsoft.Authorization/roleDefinitions/read", "what each role allows", providers+"Microsoft.Authorization/roleDefinitions"),
	"Microsoft.Authorization/roleDefinitions/get":  list("Microsoft.Authorization/roleDefinitions/read", "roles defined below the subscription", "**/providers/Microsoft.Authorization/roleDefinitions/*"),
	"Microsoft.Authorization/denyAssignments/list": list("Microsoft.Authorization/denyAssignments/read", "what is denied whatever roles say", providers+"Microsoft.Authorization/denyAssignments"),

	"Microsoft.Insights/activityLogAlerts/list": list("Microsoft.Insights/activityLogAlerts/read", "alerts on changes", providers+"Microsoft.Insights/activityLogAlerts"),
	"Microsoft.Insights/diagnosticSettings/list": list("Microsoft.Insights/diagnosticSettings/read", "where logs are sent",
		"**/providers/Microsoft.Insights/diagnosticSettings"),
	"Microsoft.Insights/eventtypes/values/list":         list("Microsoft.Insights/eventtypes/values/read", "the activity log", providers+"Microsoft.Insights/eventtypes/management/values"),
	"Microsoft.Security/pricings/list":                  list("Microsoft.Security/pricings/read", "Defender plans", providers+"Microsoft.Security/pricings"),
	"Microsoft.CognitiveServices/accounts/list":         list("Microsoft.CognitiveServices/accounts/read", "Azure OpenAI and AI services", providers+"Microsoft.CognitiveServices/accounts"),
	"Microsoft.MachineLearningServices/workspaces/list": list("Microsoft.MachineLearningServices/workspaces/read", "Machine Learning workspaces", providers+"Microsoft.MachineLearningServices/workspaces"),
	"Microsoft.ServiceBus/namespaces/list":              list("Microsoft.ServiceBus/namespaces/read", "Service Bus", providers+"Microsoft.ServiceBus/namespaces"),
	"Microsoft.EventHub/namespaces/list":                list("Microsoft.EventHub/namespaces/read", "Event Hubs", providers+"Microsoft.EventHub/namespaces"),
}

// gate refuses a request that is not the listed operation: its method, its host
// and its path all have to be what the operation says.
func (cl *cloud) gate(identityHost string) func(string, *http.Request) error {
	return func(name string, r *http.Request) error {
		op, ok := operations[name]
		if !ok {
			return errors.New("the operation is not on the list of reads")
		}
		method := http.MethodGet
		if op.host == hostLogin {
			method = http.MethodPost // a token request, which changes nothing
		}
		if r.Method != method {
			return fmt.Errorf("the method is %.10s, and the operation is a %s", r.Method, method)
		}
		host := strings.ToLower(r.URL.Host)
		if r.URL.Scheme == "https" {
			host = strings.TrimSuffix(host, ":443")
		}
		scheme := "https"
		var hostOK bool
		switch op.host {
		case hostARM:
			hostOK = host == cl.arm
		case hostLogin:
			hostOK = slices.Contains(cl.login, host)
		case hostBlob:
			account, ok := strings.CutSuffix(host, cl.blob)
			hostOK = ok && accountName.MatchString(account)
		case hostInstance:
			hostOK, scheme = host == instanceHost, "http"
		case hostIdentity:
			hostOK, scheme = host != "" && host == identityHost, "http"
		}
		if !hostOK || r.URL.User != nil {
			return fmt.Errorf("%.100q is not a host this operation is sent to", r.URL.Host)
		}
		if r.URL.Scheme != scheme {
			return fmt.Errorf("the scheme has to be %s", scheme)
		}
		if !pathMatches(op.path, r.URL.EscapedPath()) {
			return errors.New("the path is not the one of the operation")
		}
		return nil
	}
}

const instanceHost = "169.254.169.254"

var accountName = regexp.MustCompile(`^[a-z0-9]{3,24}$`)

// loopbackHost reports whether a host, with or without a port, is this machine.
func loopbackHost(hostname string) bool {
	if hostname == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(hostname)
	return err == nil && a.IsLoopback()
}

// pathMatches compares an escaped path with a pattern. A segment that could
// move the request elsewhere once decoded is refused.
func pathMatches(pattern, escaped string) bool {
	parts := strings.Split(strings.TrimPrefix(escaped, "/"), "/")
	for i, p := range parts {
		lower := strings.ToLower(p)
		switch {
		case lower == "." || lower == ".." || lower == "%2e" || lower == "%2e%2e" || lower == ".%2e" || lower == "%2e.":
			return false
		case strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(p, `\`):
			// The resource manager decodes these; blob names may hold them,
			// and are matched by ** which takes any number of segments.
			return false
		case p == "" && i < len(parts)-1:
			return false
		}
	}
	if pattern == "**" {
		return true
	}
	return segments(strings.Split(strings.TrimPrefix(pattern, "/"), "/"), parts)
}

func segments(pattern, parts []string) bool {
	if len(pattern) == 0 {
		return len(parts) == 0
	}
	if pattern[0] == "**" {
		for n := 1; n <= len(parts); n++ {
			if segments(pattern[1:], parts[n:]) {
				return true
			}
		}
		return false
	}
	if len(parts) == 0 || parts[0] == "" || pattern[0] != "*" && !strings.EqualFold(pattern[0], parts[0]) {
		return false
	}
	return segments(pattern[1:], parts[1:])
}

// Permission is one read the collector may make.
type Permission struct {
	Operation  string
	Permission string
	For        string
	Optional   string // the flag that needs it
}

// Permissions lists what a scan reads, sorted by operation.
func Permissions() []Permission {
	var out []Permission
	for name, op := range operations {
		if op.permission != "" {
			out = append(out, Permission{Operation: name, Permission: op.permission, For: op.use, Optional: op.optional})
		}
	}
	slices.SortFunc(out, func(a, b Permission) int { return strings.Compare(a.Operation, b.Operation) })
	return out
}

// Role is a custom role that allows what a scan without extra flags reads, in
// the form az role definition create takes. The built-in Reader role allows all
// of it too. Reading blobs for --sample-data needs Storage Blob Data Reader.
func Role() string {
	var actions []string
	for _, p := range Permissions() {
		if p.Optional == "" {
			actions = append(actions, p.Permission)
		}
	}
	slices.Sort(actions)
	role := struct {
		Name             string
		IsCustom         bool
		Description      string
		Actions          []string
		NotActions       []string
		DataActions      []string
		NotDataActions   []string
		AssignableScopes []string
	}{
		Name:             "Kestrel Reader",
		IsCustom:         true,
		Description:      "Read what a Kestrel scan looks at.",
		Actions:          slices.Compact(actions),
		NotActions:       []string{},
		DataActions:      []string{},
		NotDataActions:   []string{},
		AssignableScopes: []string{"/subscriptions/00000000-0000-0000-0000-000000000000"},
	}
	out, _ := json.MarshalIndent(role, "", "  ")
	return string(out) + "\n"
}
