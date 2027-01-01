package azure

import (
	"context"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	aiVersion        = "2024-10-01"
	mlVersion        = "2025-06-01"
	messagingVersion = "2024-01-01"
)

type cognitiveProps struct {
	PublicNetworkAccess string       `json:"publicNetworkAccess"`
	NoLocalAuth         *bool        `json:"disableLocalAuth"`
	ACLs                *networkACLs `json:"networkAcls"`
	Encryption          *struct {
		KeySource string `json:"keySource"`
	} `json:"encryption"`
}

type workspaceProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
}

type namespaceProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	NoLocalAuth         *bool  `json:"disableLocalAuth"`
	MinTLS              string `json:"minimumTlsVersion"`
}

// services reads the AI services and the message brokers.
func (s *scan) services(ctx context.Context) {
	accounts, _ := listed[cognitiveProps](ctx, s, "Microsoft.CognitiveServices/accounts", aiVersion)
	for _, a := range accounts {
		p := a.Properties
		props := map[string]any{model.PropAISystem: true, model.PropLocalAuth: !or(p.NoLocalAuth, false),
			model.PropEncrypted: true}
		if a.Kind != "" {
			props[model.PropEngine] = lower(a.Kind)
		}
		if p.Encryption != nil && p.Encryption.KeySource != "" {
			props[model.PropCustomerKey] = strings.EqualFold(p.Encryption.KeySource, "Microsoft.KeyVault")
		}
		networkProps(props, p.PublicNetworkAccess, p.ACLs)
		s.add(model.NodeAIService, a.head, "Microsoft.CognitiveServices/accounts", true, props)
		s.register(a.head)
	}

	workspaces, _ := listed[workspaceProps](ctx, s, "Microsoft.MachineLearningServices/workspaces", mlVersion)
	for _, w := range workspaces {
		props := map[string]any{model.PropAISystem: true, model.PropEncrypted: true}
		// A workspace has no firewall of its own: public access means any address.
		networkProps(props, w.Properties.PublicNetworkAccess, nil)
		s.add(model.NodeAIService, w.head, "Microsoft.MachineLearningServices/workspaces", true, props)
		s.register(w.head)
	}

	for _, namespace := range []string{"Microsoft.ServiceBus", "Microsoft.EventHub"} {
		all, _ := listed[namespaceProps](ctx, s, namespace+"/namespaces", messagingVersion)
		for _, n := range all {
			p := n.Properties
			local := !or(p.NoLocalAuth, false)
			props := map[string]any{model.PropLocalAuth: local, model.PropEncrypted: true}
			if v, ok := tlsVersion(p.MinTLS); ok {
				props[model.PropMinTLS] = v
			}
			// The firewall of a namespace is a resource of its own, which is not
			// read, so only the endpoint is known.
			if p.PublicNetworkAccess != "" {
				endpoint, _ := anyNetwork(p.PublicNetworkAccess, nil)
				set(props, model.PropPublicEndpoint, endpoint)
			}
			node := s.add(model.NodeQueue, n.head, namespace+"/namespaces", true, props)
			s.register(n.head)
			s.access.resources = append(s.access.resources, rbac.Resource{
				Node: node, ID: strings.ToLower(n.ID), Type: model.NodeQueue, Kind: rbac.Messaging,
				Keys: strings.ToLower(n.ID), LocalAuth: &local,
			})
		}
	}
}
