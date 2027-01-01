package azure

import (
	"fmt"
	"strings"
)

// cloud is one Azure cloud with the only hosts a credential of it is sent to.
type cloud struct {
	name   string
	login  []string // the first is used
	arm    string
	blob   string // suffix of a storage account's blob host
	scopes string // the audience of a management token
}

var clouds = []cloud{
	{
		name:  "AzureCloud",
		login: []string{"login.microsoftonline.com"},
		arm:   "management.azure.com",
		blob:  ".blob.core.windows.net",
	},
	{
		name:  "AzureUSGovernment",
		login: []string{"login.microsoftonline.us"},
		arm:   "management.usgovcloudapi.net",
		blob:  ".blob.core.usgovcloudapi.net",
	},
	{
		name:  "AzureChinaCloud",
		login: []string{"login.chinacloudapi.cn", "login.partner.microsoftonline.cn"},
		arm:   "management.chinacloudapi.cn",
		blob:  ".blob.core.chinacloudapi.cn",
	},
}

// storageResource is the audience of a token for blob data. It is the same in
// every cloud, which Microsoft does not say clearly for the national ones.
const storageResource = "https://storage.azure.com/"

func (c *cloud) armResource() string { return "https://" + c.arm + "/" }

// chooseCloud picks by name, or by the authority host that workload identity
// sets. An unknown value is an error, so that no credential goes to a host that
// is not on the list.
func chooseCloud(name, authority string) (*cloud, error) {
	if name != "" {
		for i := range clouds {
			if strings.EqualFold(clouds[i].name, name) {
				return &clouds[i], nil
			}
		}
		return nil, fmt.Errorf("azure: the cloud %.40q is not known; use AzureCloud, AzureUSGovernment or AzureChinaCloud", name)
	}
	if authority == "" {
		return &clouds[0], nil
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(authority, "https://"), "/"))
	for i := range clouds {
		for _, h := range clouds[i].login {
			if h == host {
				return &clouds[i], nil
			}
		}
	}
	return nil, fmt.Errorf("azure: AZURE_AUTHORITY_HOST %.80q is not a sign-in host of an Azure cloud", authority)
}
