package azure_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/Kestrel/internal/azure"
)

// The ids are made up.
const (
	sub    = "11112222-3333-4444-5555-666677778888"
	tenant = "99998888-7777-6666-5555-444433332222"

	webID      = "aaaaaaaa-0000-0000-0000-000000000001" // the web machine's identity
	webClient  = "aaaaaaaa-0000-0000-0000-0000000000c1"
	poolID     = "aaaaaaaa-0000-0000-0000-000000000002" // the scale set's
	apiID      = "aaaaaaaa-0000-0000-0000-000000000003" // the function app's
	ownerUser  = "bbbbbbbb-0000-0000-0000-000000000001"
	pipeline   = "bbbbbbbb-0000-0000-0000-000000000002" // an application that is Owner
	operators  = "bbbbbbbb-0000-0000-0000-000000000003" // a group
	ownerRole  = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	readerRole = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	blobRole   = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
	vmRole     = "cccccccc-0000-0000-0000-000000000001" // custom, defined on a resource group
)

var (
	token        = "test-token-" + "value-0123456789"
	clientSecret = "not-a-real-" + "client-secret-0123456789"
	envSecret    = "not-a-real-" + "password-hunter-0123456789"
)

func rg(provider string) string {
	return "/subscriptions/" + sub + "/resourceGroups/app/providers/" + provider
}

var (
	subPath   = "/subscriptions/" + sub
	nsgSubnet = rg("Microsoft.Network/networkSecurityGroups/subnet-nsg")
	nsgNIC    = rg("Microsoft.Network/networkSecurityGroups/nic-nsg")
	vnet      = rg("Microsoft.Network/virtualNetworks/net")
	subnetID  = vnet + "/subnets/default"
	webVM     = rg("Microsoft.Compute/virtualMachines/web")
	backVM    = rg("Microsoft.Compute/virtualMachines/back")
	webNIC    = rg("Microsoft.Network/networkInterfaces/web-nic")
	backNIC   = rg("Microsoft.Network/networkInterfaces/back-nic")
	webPIP    = rg("Microsoft.Network/publicIPAddresses/web-ip")
	lbPIP     = rg("Microsoft.Network/publicIPAddresses/lb-ip")
	lbID      = rg("Microsoft.Network/loadBalancers/front")
	identity  = rg("Microsoft.ManagedIdentity/userAssignedIdentities/web-id")
	private   = rg("Microsoft.Storage/storageAccounts/privatedata")
	public    = rg("Microsoft.Storage/storageAccounts/publicsite")
	sqlServer = rg("Microsoft.Sql/servers/sql1")
	pg        = rg("Microsoft.DBforPostgreSQL/flexibleServers/pg1")
	mysql     = rg("Microsoft.DBforMySQL/flexibleServers/my1")
	vault     = rg("Microsoft.KeyVault/vaults/kv1")
	site      = rg("Microsoft.Web/sites/api")
)

func values(items ...string) string { return `{"value":[` + strings.Join(items, ",") + `]}` }

func q(s string) string { return `"` + s + `"` }

// res writes a resource as the resource manager does.
func res(id, extra, properties string) string {
	name := id[strings.LastIndexByte(id, '/')+1:]
	if extra != "" {
		extra = "," + extra
	}
	return `{"id":` + q(id) + `,"name":` + q(name) + `,"location":"westeurope"` + extra + `,"properties":{` + properties + `}}`
}

func rule(name, access string, priority, source, ports string) string {
	return `{"name":` + q(name) + `,"properties":{"direction":"Inbound","access":` + q(access) + `,"protocol":"Tcp","priority":` + priority +
		`,"sourceAddressPrefix":` + q(source) + `,"sourcePortRange":"*","destinationAddressPrefix":"*","destinationPortRanges":[` + ports + `]}}`
}

func assignment(principal, kind, role, scope string) string {
	return `{"id":"a","name":"a","properties":{"principalId":` + q(principal) + `,"principalType":` + q(kind) +
		`,"roleDefinitionId":` + q(subPath+"/providers/Microsoft.Authorization/roleDefinitions/"+role) + `,"scope":` + q(scope) + `}}`
}

func role(id, name, kind, actions, dataActions string) string {
	return `{"id":` + q(subPath+"/providers/Microsoft.Authorization/roleDefinitions/"+id) + `,"name":` + q(id) +
		`,"properties":{"roleName":` + q(name) + `,"type":` + q(kind) + `,"permissions":[{"actions":[` + actions +
		`],"notActions":[],"dataActions":[` + dataActions + `],"notDataActions":[]}]}}`
}

// subscription is the answers of one subscription, by path in lower case.
func subscription() map[string]string {
	p := subPath + "/providers/"
	m := map[string]string{
		subPath:          `{"subscriptionId":"` + sub + `","displayName":"example","tenantId":"` + tenant + `","state":"Enabled"}`,
		"/subscriptions": values(`{"subscriptionId":"`+sub+`","displayName":"example","state":"Enabled"}`, `{"subscriptionId":"00000000-0000-0000-0000-00000000dead","displayName":"old","state":"Disabled"}`),

		p + "Microsoft.Network/networkSecurityGroups": values(
			res(nsgSubnet, "", `"securityRules":[`+rule("in", "Allow", "100", "Internet", `"22","443","8080"`)+`],"subnets":[{"id":`+q(subnetID)+`}]`),
			res(nsgNIC, "", `"securityRules":[`+rule("ssh", "Allow", "100", "*", `"22"`)+`],"networkInterfaces":[{"id":`+q(webNIC)+`}]`),
		),
		p + "Microsoft.Network/networkInterfaces": values(
			res(webNIC, "", `"networkSecurityGroup":{"id":`+q(nsgNIC)+`},"ipConfigurations":[{"id":`+q(webNIC+"/ipConfigurations/one")+
				`,"properties":{"privateIPAddress":"10.0.0.4","subnet":{"id":`+q(subnetID)+`},"publicIPAddress":{"id":`+q(webPIP)+`}}}]`),
			res(backNIC, "", `"ipConfigurations":[{"id":`+q(backNIC+"/ipConfigurations/one")+
				`,"properties":{"privateIPAddress":"10.0.0.5","subnet":{"id":`+q(subnetID)+`}}}]`),
		),
		p + "Microsoft.Network/publicIPAddresses": values(
			res(webPIP, `"sku":{"name":"Standard"}`, `"ipAddress":"203.0.113.10"`),
			res(lbPIP, `"sku":{"name":"Standard"}`, `"ipAddress":"203.0.113.11"`),
		),
		p + "Microsoft.Network/virtualNetworks": values(res(vnet, "", `"subnets":[{"id":`+q(subnetID)+
			`,"properties":{"addressPrefix":"10.0.0.0/24","networkSecurityGroup":{"id":`+q(nsgSubnet)+`}}}]`)),
		p + "Microsoft.Network/networkWatchers": values(res(rg("Microsoft.Network/networkWatchers/watch"), "", "")),
		rg("Microsoft.Network/networkWatchers/watch/flowLogs"): values(res(rg("Microsoft.Network/networkWatchers/watch/flowLogs/net"), "",
			`"targetResourceId":`+q(vnet)+`,"enabled":true,"retentionPolicy":{"days":30,"enabled":true}`)),
		p + "Microsoft.Network/loadBalancers": values(res(lbID, `"sku":{"name":"Standard"}`,
			`"frontendIPConfigurations":[{"id":`+q(lbID+"/frontendIPConfigurations/f")+`,"properties":{"publicIPAddress":{"id":`+q(lbPIP)+`}}}],`+
				`"backendAddressPools":[{"id":`+q(lbID+"/backendAddressPools/b")+`,"properties":{"backendIPConfigurations":[{"id":`+q(backNIC+"/ipConfigurations/one")+`}]}}],`+
				`"loadBalancingRules":[{"properties":{"protocol":"Tcp","frontendPort":80,"backendPort":8080,"frontendIPConfiguration":{"id":`+q(lbID+"/frontendIPConfigurations/f")+
				`},"backendAddressPool":{"id":`+q(lbID+"/backendAddressPools/b")+`}}}]`)),
		p + "Microsoft.Network/applicationGateways": values(),

		p + "Microsoft.Compute/virtualMachines": values(
			res(webVM, `"identity":{"type":"UserAssigned","userAssignedIdentities":{`+q(identity)+`:{"principalId":"`+webID+`","clientId":"`+webClient+`"}}}`,
				`"osProfile":{"linuxConfiguration":{"disablePasswordAuthentication":false}},"storageProfile":{"osDisk":{"osType":"Linux"}},`+
					`"networkProfile":{"networkInterfaces":[{"id":`+q(webNIC)+`}]}`),
			res(backVM, "", `"osProfile":{"linuxConfiguration":{"disablePasswordAuthentication":true}},"securityProfile":{"uefiSettings":{"secureBootEnabled":true}},`+
				`"storageProfile":{"osDisk":{"osType":"Linux"}},"networkProfile":{"networkInterfaces":[{"id":`+q(backNIC)+`}]}`),
		),
		p + "Microsoft.Compute/virtualMachines?statusonly": values(
			res(webVM, "", `"instanceView":{"statuses":[{"code":"ProvisioningState/succeeded"},{"code":"PowerState/running"}]}`)),
		p + "Microsoft.Compute/virtualMachineScaleSets": values(res(rg("Microsoft.Compute/virtualMachineScaleSets/pool"),
			`"identity":{"type":"SystemAssigned","principalId":"`+poolID+`"}`,
			`"virtualMachineProfile":{"osProfile":{"linuxConfiguration":{"disablePasswordAuthentication":true}},"storageProfile":{"osDisk":{"osType":"Linux"}},"networkProfile":{"networkInterfaceConfigurations":[{"properties":{"ipConfigurations":[{"properties":{"subnet":{"id":`+q(subnetID)+`}}}]}}]}}`)),
		p + "Microsoft.Compute/disks": values(
			res(rg("Microsoft.Compute/disks/data"), "", `"diskState":"Attached","encryption":{"type":"EncryptionAtRestWithPlatformKey"},"networkAccessPolicy":"AllowAll","publicNetworkAccess":"Enabled"`),
			res(rg("Microsoft.Compute/disks/safe"), "", `"encryption":{"type":"EncryptionAtRestWithCustomerKey"},"networkAccessPolicy":"DenyAll"`)),
		p + "Microsoft.Compute/snapshots": values(res(rg("Microsoft.Compute/snapshots/old"), "", `"encryption":{"type":"EncryptionAtRestWithPlatformKey"},"networkAccessPolicy":"DenyAll"`)),

		p + "Microsoft.Storage/storageAccounts": values(
			res(private, `"kind":"StorageV2"`, `"allowBlobPublicAccess":false,"allowSharedKeyAccess":false,"supportsHttpsTrafficOnly":true,"minimumTlsVersion":"TLS1_2",`+
				`"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Deny"},"encryption":{"keySource":"Microsoft.Keyvault"}`),
			// An old account that says little.
			res(public, `"kind":"Storage"`, `"supportsHttpsTrafficOnly":false`)),
		private + "/blobServices/default": `{"properties":{"isVersioningEnabled":true,"deleteRetentionPolicy":{"enabled":true,"days":7}}}`,
		public + "/blobServices/default":  `{"properties":{}}`,
		private + "/blobServices/default/containers": values(
			res(private+"/blobServices/default/containers/records", "", `"publicAccess":"None"`)),
		public + "/blobServices/default/containers": values(
			res(public+"/blobServices/default/containers/assets", "", `"publicAccess":"Blob"`),
			res(public+"/blobServices/default/containers/logs", "", `"publicAccess":"None"`)),

		p + "Microsoft.Sql/servers":                                       values(res(sqlServer, "", `"publicNetworkAccess":"Enabled","minimalTlsVersion":"1.2"`)),
		sqlServer + "/firewallRules":                                      values(`{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}`),
		sqlServer + "/administrators":                                     values(),
		sqlServer + "/auditingSettings/default":                           `{"properties":{"state":"Disabled"}}`,
		sqlServer + "/encryptionProtector/current":                        `{"properties":{"serverKeyType":"ServiceManaged"}}`,
		sqlServer + "/databases":                                          values(res(sqlServer+"/databases/master", "", ""), res(sqlServer+"/databases/orders", "", "")),
		sqlServer + "/databases/orders/transparentDataEncryption/current": `{"properties":{"state":"Disabled"}}`,

		p + "Microsoft.DBforPostgreSQL/flexibleServers": values(res(pg, "", `"network":{"publicNetworkAccess":"Disabled"},"authConfig":{"passwordAuth":"Disabled","activeDirectoryAuth":"Enabled"},`+
			`"dataEncryption":{"type":"AzureKeyVault"},"backup":{"backupRetentionDays":14}`)),
		pg + "/firewallRules":                              values(),
		pg + "/administrators":                             values(`{"properties":{"principalType":"Group"}}`),
		pg + "/configurations/require_secure_transport":    `{"properties":{"value":"on"}}`,
		pg + "/configurations/ssl_min_protocol_version":    `{"properties":{"value":"TLSv1.2"}}`,
		p + "Microsoft.DBforMySQL/flexibleServers":         values(res(mysql, "", `"network":{"publicNetworkAccess":"Enabled"},"backup":{"backupRetentionDays":7}`)),
		mysql + "/firewallRules":                           values(`{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"0.0.0.0"}}`),
		mysql + "/configurations/require_secure_transport": `{"properties":{"value":"OFF"}}`,
		mysql + "/configurations/tls_version":              `{"properties":{"value":"TLSv1,TLSv1.2"}}`,
		p + "Microsoft.DocumentDB/databaseAccounts": values(res(rg("Microsoft.DocumentDB/databaseAccounts/cos"), "",
			`"publicNetworkAccess":"Enabled","ipRules":[{"ipAddressOrRange":"198.51.100.0/24"}],"disableLocalAuth":false,"minimalTlsVersion":"Tls12"`)),

		p + "Microsoft.KeyVault/vaults": values(res(vault, "", "")),
		vault:                           res(vault, "", `"enableRbacAuthorization":false,"publicNetworkAccess":"Enabled","accessPolicies":[{"objectId":"`+webID+`","permissions":{"secrets":["get","list"]}}]`),
		vault + "/providers/Microsoft.Insights/diagnosticSettings": values(),

		p + "Microsoft.Web/sites": values(res(site, `"kind":"functionapp,linux,container","identity":{"type":"SystemAssigned","principalId":"`+apiID+`"}`,
			`"httpsOnly":false,"defaultHostName":"api.example.com","state":"Running"`)),
		site + "/config/web": `{"properties":{"minTlsVersion":"1.0","ftpsState":"AllAllowed","remoteDebuggingEnabled":true,"linuxFxVersion":"DOCKER|registry.example.com/api:1"}}`,

		p + "Microsoft.App/containerApps": values(res(rg("Microsoft.App/containerApps/web"), "",
			`"managedEnvironmentId":`+q(rg("Microsoft.App/managedEnvironments/env"))+`,"configuration":{"ingress":{"external":true,"allowInsecure":false}},`+
				`"template":{"containers":[{"image":"registry.example.com/web:2","env":[{"name":"DB_PASSWORD","value":"`+envSecret+`"},{"name":"MODE","value":"prod"}]}]}`)),
		p + "Microsoft.App/managedEnvironments": values(res(rg("Microsoft.App/managedEnvironments/env"), "", `"vnetConfiguration":{"internal":false}`)),
		p + "Microsoft.ContainerInstance/containerGroups": values(res(rg("Microsoft.ContainerInstance/containerGroups/job"), "",
			`"containers":[{"properties":{"image":"registry.example.com/job@sha256:`+strings.Repeat("a", 64)+`","environmentVariables":[{"name":"API_TOKEN","value":"`+envSecret+`"}]}}],`+
				`"ipAddress":{"type":"Public","ip":"203.0.113.12","ports":[{"port":9000,"protocol":"TCP"}]}`)),

		p + "Microsoft.ContainerService/managedClusters": values(res(rg("Microsoft.ContainerService/managedClusters/aks"),
			`"identity":{"type":"SystemAssigned","principalId":"aaaaaaaa-0000-0000-0000-000000000004"}`,
			`"fqdn":"AKS-abc.hcp.westeurope.azmk8s.io","enableRBAC":true,"networkProfile":{"networkPolicy":"none"},"apiServerAccessProfile":{}`)),
		p + "Microsoft.ContainerRegistry/registries": values(res(rg("Microsoft.ContainerRegistry/registries/reg"), "",
			`"adminUserEnabled":true,"anonymousPullEnabled":true,"publicNetworkAccess":"Enabled"`)),

		p + "Microsoft.CognitiveServices/accounts": values(res(rg("Microsoft.CognitiveServices/accounts/llm"), `"kind":"OpenAI"`,
			`"publicNetworkAccess":"Enabled","disableLocalAuth":false`)),
		p + "Microsoft.MachineLearningServices/workspaces": values(res(rg("Microsoft.MachineLearningServices/workspaces/ml"), "", `"publicNetworkAccess":"Disabled"`)),
		p + "Microsoft.ServiceBus/namespaces":              values(res(rg("Microsoft.ServiceBus/namespaces/bus"), "", `"disableLocalAuth":false,"minimumTlsVersion":"1.0","publicNetworkAccess":"Enabled"`)),
		p + "Microsoft.EventHub/namespaces":                values(res(rg("Microsoft.EventHub/namespaces/hub"), "", `"disableLocalAuth":true,"minimumTlsVersion":"1.2"`)),

		p + "Microsoft.ManagedIdentity/userAssignedIdentities": values(res(identity, "", `"principalId":"`+webID+`","clientId":"`+webClient+`"`)),
		identity + "/federatedIdentityCredentials": values(res(identity+"/federatedIdentityCredentials/ci", "",
			`"issuer":"https://token.actions.githubusercontent.com","subject":"repo:example/app:pull_request"`)),

		p + "Microsoft.Authorization/roleAssignments": values(
			assignment(webID, "ServicePrincipal", blobRole, private),
			assignment(ownerUser, "User", ownerRole, subPath),
			assignment(pipeline, "ServicePrincipal", ownerRole, "/providers/Microsoft.Management/managementGroups/root"),
			assignment(operators, "Group", vmRole, subPath+"/resourceGroups/app"),
			assignment(poolID, "ServicePrincipal", readerRole, subPath),
		),
		p + "Microsoft.Authorization/roleDefinitions": values(
			role(ownerRole, "Owner", "BuiltInRole", `"*"`, ""),
			role(readerRole, "Reader", "BuiltInRole", `"*/read"`, ""),
			role(blobRole, "Storage Blob Data Reader", "BuiltInRole", `"Microsoft.Storage/storageAccounts/blobServices/containers/read"`,
				`"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"`),
		),
		p + "Microsoft.Authorization/roleDefinitions/" + vmRole: role(vmRole, "VM operator", "CustomRole", `"Microsoft.Compute/virtualMachines/runCommand/action"`, ""),
		p + "Microsoft.Authorization/denyAssignments":           values(),

		p + "Microsoft.Insights/diagnosticSettings": values(),
		p + "Microsoft.Insights/activityLogAlerts": values(res(rg("Microsoft.Insights/activityLogAlerts/nsg"), "",
			`"enabled":true,"scopes":[`+q(subPath)+`],"actions":{"actionGroups":[{"actionGroupId":"g"}]},"condition":{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Network/networkSecurityGroups/write"}]}`)),
		p + "Microsoft.Security/pricings": values(
			res(subPath+"/providers/Microsoft.Security/pricings/VirtualMachines", "", `"pricingTier":"Free"`),
			res(subPath+"/providers/Microsoft.Security/pricings/StorageAccounts", "", `"pricingTier":"Standard"`)),
	}
	out := map[string]string{}
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}
	return out
}

// card numbers that payment providers publish for testing.
var cards = "name,card\n" + "a,4111" + "111111111111\n" + "b,5555" + "555555554444\n" + "c,4012" + "888888881881\n" +
	"d,5105" + "105105105100\n" + "e,3782" + "82246310005\n"

type fake struct {
	mu      sync.Mutex
	answers map[string]string // path in lower case
	status  map[string]int    // answered with an error instead
	errors  map[string]string // and with this body
	blobs   map[string]string // host and path
	asked   []string          // method, host, path
	auth    []string
	query   []string // path and query, decoded
	server  *httptest.Server
}

func newFake(t *testing.T) *fake {
	f := &fake{answers: subscription(), status: map[string]int{}, errors: map[string]string{}, blobs: map[string]string{}}
	f.blobs["privatedata.blob.core.windows.net/records?list"] = `<EnumerationResults><Blobs><Blob><Name>cards.csv</Name><Properties>` +
		`<Content-Length>120</Content-Length><Content-Type>text/csv</Content-Type></Properties></Blob></Blobs><NextMarker/></EnumerationResults>`
	f.blobs["privatedata.blob.core.windows.net/records/cards.csv"] = cards
	for _, c := range []string{"assets", "logs"} {
		f.blobs["publicsite.blob.core.windows.net/"+c+"?list"] = `<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>`
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, r.Method+" "+r.Host+r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	q, _ := url.QueryUnescape(r.URL.RawQuery)
	f.query = append(f.query, r.URL.Path+"?"+q)
	path := strings.ToLower(r.URL.Path)
	switch {
	case strings.HasSuffix(path, "/oauth2/v2.0/token") && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "grant_type=client_credentials") {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, `{"access_token":"`+token+`","expires_in":3600,"token_type":"Bearer"}`)
		return
	case strings.HasPrefix(path, "/metadata/identity/") || strings.HasPrefix(path, "/msi/token"):
		if r.Header.Get("Metadata") != "true" && r.Header.Get("X-IDENTITY-HEADER") == "" {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, `{"access_token":"`+token+`","expires_in":"3600"}`)
		return
	case r.Method != http.MethodGet:
		w.WriteHeader(405)
		return
	}
	if strings.Contains(r.Host, ".blob.") {
		key := r.Host + r.URL.Path
		if r.URL.Query().Get("comp") == "list" {
			key += "?list"
		}
		if body, ok := f.blobs[key]; ok {
			io.WriteString(w, body)
			return
		}
		w.WriteHeader(404)
		return
	}
	if r.URL.Query().Get("statusOnly") == "true" {
		path += "?statusonly"
	}
	if code := f.status[path]; code != 0 {
		w.WriteHeader(code)
		body := f.errors[path]
		if body == "" {
			body = `{"error":{"code":"AuthorizationFailed","message":"not allowed"}}`
		}
		io.WriteString(w, body)
		return
	}
	body, ok := f.answers[path]
	if !ok {
		w.WriteHeader(404)
		io.WriteString(w, `{"error":{"code":"ResourceNotFound","message":"no answer for this"}}`)
		return
	}
	io.WriteString(w, body)
}

// noRun stands in for a machine with no Azure CLI.
func noRun(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("not found")
}

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func secretEnv() func(string) string {
	return env(map[string]string{"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": webClient,
		"AZURE_CLIENT_SECRET": clientSecret, "AZURE_SUBSCRIPTION_ID": sub})
}

func (f *fake) options(t *testing.T) azure.Options {
	return azure.Options{Getenv: secretEnv(), Home: t.TempDir(), Endpoint: f.server.URL, Run: noRun}
}

func (f *fake) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// raw answers a path with an error of its own.
func (f *fake) raw(path string, status int, body string) {
	f.status[path], f.errors[path] = status, body
}

// newFailing refuses every request with a body.
func newFailing(t *testing.T, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func (f *fake) queries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.query)
}
