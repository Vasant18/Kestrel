package azure

import (
	"context"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	aksVersion      = "2025-05-01"
	registryVersion = "2023-07-01"
	maxRanges       = 200
)

type clusterProps struct {
	Version             string `json:"kubernetesVersion"`
	FQDN                string `json:"fqdn"`
	PrivateFQDN         string `json:"privateFQDN"`
	RBAC                *bool  `json:"enableRBAC"`
	NoLocalAccounts     *bool  `json:"disableLocalAccounts"`
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	Access              *struct {
		Private    *bool    `json:"enablePrivateCluster"`
		PublicName *bool    `json:"enablePrivateClusterPublicFQDN"`
		Ranges     []string `json:"authorizedIPRanges"`
		NoRun      *bool    `json:"disableRunCommand"`
	} `json:"apiServerAccessProfile"`
	AAD *struct {
		AzureRBAC *bool `json:"enableAzureRBAC"`
	} `json:"aadProfile"`
	Network *struct {
		Policy string `json:"networkPolicy"`
	} `json:"networkProfile"`
	Upgrade *struct {
		Channel string `json:"upgradeChannel"`
	} `json:"autoUpgradeProfile"`
}

type registryProps struct {
	LoginServer         string       `json:"loginServer"`
	AdminUser           *bool        `json:"adminUserEnabled"`
	AnonymousPull       *bool        `json:"anonymousPullEnabled"`
	PublicNetworkAccess string       `json:"publicNetworkAccess"`
	NetworkRules        *networkACLs `json:"networkRuleSet"`
}

func (s *scan) registriesAndClusters(ctx context.Context) {
	s.clusters(ctx)
	s.registries(ctx)
}

func (s *scan) clusters(ctx context.Context) {
	all, _ := listed[clusterProps](ctx, s, "Microsoft.ContainerService/managedClusters", aksVersion)
	for _, c := range all {
		p := c.Properties
		private := p.Access != nil && or(p.Access.Private, false)
		publicName := private && or(p.Access.PublicName, false)
		host := p.FQDN
		if private && !publicName && p.PrivateFQDN != "" {
			host = p.PrivateFQDN
		}
		local := !or(p.NoLocalAccounts, false)
		azureRBAC := p.AAD != nil && or(p.AAD.AzureRBAC, false)
		props := map[string]any{model.PropLocalAuth: local}
		if host != "" {
			props[model.PropEndpoint] = lower(host)
		}
		if p.Version != "" {
			props[model.PropVersion] = model.Short(p.Version, 64)
		}
		set(props, model.PropAzureKubernetesRBAC, p.RBAC)
		if p.Network != nil {
			policy := strings.ToLower(p.Network.Policy)
			props[model.PropNetworkPolicy] = policy != "" && policy != "none"
		}
		props[model.PropAutoUpdate] = p.Upgrade != nil && p.Upgrade.Channel != "" && !strings.EqualFold(p.Upgrade.Channel, "none")

		public := !private && !strings.EqualFold(p.PublicNetworkAccess, "Disabled")
		var ranges []string
		if p.Access != nil {
			for _, r := range p.Access.Ranges[:min(len(p.Access.Ranges), maxRanges)] {
				ranges = append(ranges, model.Short(r, 64))
			}
		}
		props[model.PropPublicEndpoint] = public
		props[model.PropAllowedCIDRs] = orEmpty(ranges)
		anywhere := public && (len(ranges) == 0 || coversInternet(ranges))
		props[model.PropExposed] = anywhere
		node := s.add(model.NodeCluster, c.head, "Microsoft.ContainerService/managedClusters", true, props)
		if anywhere {
			s.exposeService(node, "tcp/443", "the API server has a public address and no list of authorized ranges")
		}
		s.register(c.head)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(c.ID), Type: model.NodeCluster, Kind: rbac.Cluster,
			LocalAccounts: &local, AzureRBAC: azureRBAC, Entra: p.AAD != nil,
			NoRunCommand: p.Access != nil && or(p.Access.NoRun, false),
		})
	}
}

func (s *scan) registries(ctx context.Context) {
	all, _ := listed[registryProps](ctx, s, "Microsoft.ContainerRegistry/registries", registryVersion)
	for _, r := range all {
		p := r.Properties
		props := map[string]any{model.PropEncrypted: true}
		set(props, model.PropLocalAuth, p.AdminUser)
		set(props, model.PropAnonymousAccess, p.AnonymousPull)
		networkProps(props, p.PublicNetworkAccess, p.NetworkRules)
		_, reach := anyNetwork(p.PublicNetworkAccess, p.NetworkRules)
		if reach != nil && p.AnonymousPull != nil {
			props[model.PropPublic] = *reach && *p.AnonymousPull
			props[model.PropExposed] = *reach && *p.AnonymousPull
		}
		node := s.add(model.NodeRegistry, r.head, "Microsoft.ContainerRegistry/registries", true, props)
		if props[model.PropPublic] == true {
			s.exposeService(node, "tcp/443", "anyone may pull images without signing in")
		}
		s.register(r.head)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(r.ID), Type: model.NodeRegistry, Kind: rbac.Registry,
		})
	}
}
