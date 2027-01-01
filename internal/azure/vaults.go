package azure

import (
	"context"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	vaultVersion      = "2024-11-01"
	diagnosticVersion = "2021-05-01-preview"
)

type vaultProps struct {
	RBAC                *bool        `json:"enableRbacAuthorization"`
	SoftDelete          *bool        `json:"enableSoftDelete"`
	PurgeProtection     *bool        `json:"enablePurgeProtection"`
	PublicNetworkAccess string       `json:"publicNetworkAccess"`
	ACLs                *networkACLs `json:"networkAcls"`
	Policies            []struct {
		ObjectID    string `json:"objectId"`
		Permissions struct {
			Secrets []string `json:"secrets"`
		} `json:"permissions"`
	} `json:"accessPolicies"`
}

type diagnosticProps struct {
	Logs []struct {
		Category      string `json:"category"`
		CategoryGroup string `json:"categoryGroup"`
		Enabled       *bool  `json:"enabled"`
	} `json:"logs"`
}

type vaultDetail struct {
	vault          item[vaultProps]
	err            error
	diagnostics    []item[diagnosticProps]
	diagnosticsErr error
}

// diagnostics reads where the logs of a resource or the subscription are sent.
func (s *scan) diagnostics(ctx context.Context, path string) ([]item[diagnosticProps], error) {
	return under[item[diagnosticProps]](ctx, s, "Microsoft.Insights/diagnosticSettings/list",
		path+"/providers/Microsoft.Insights/diagnosticSettings", diagnosticVersion)
}

// vaults reads key vaults and their settings. Secrets, keys and certificates
// are not listed and never read: a vault is a single node.
func (s *scan) vaults(ctx context.Context) {
	found, _ := listed[struct{}](ctx, s, "Microsoft.KeyVault/vaults", vaultVersion)
	details := each(ctx, found, func(ctx context.Context, v item[struct{}]) vaultDetail {
		var d vaultDetail
		// The list may leave settings out, so each vault is read.
		d.err = s.c.get(ctx, "Microsoft.KeyVault/vaults/get", v.ID, vaultVersion, &d.vault)
		d.diagnostics, d.diagnosticsErr = s.diagnostics(ctx, v.ID)
		return d
	})
	for i, v := range found {
		s.vault(v.head, details[i])
	}
}

func (s *scan) vault(h head, d vaultDetail) {
	props := map[string]any{}
	read := s.gap("Microsoft.KeyVault/vaults/get", "key vaults", h.Name, d.err) && d.err == nil
	p := d.vault.Properties
	if read {
		if h.Location == "" {
			h.Location, h.Tags = d.vault.Location, d.vault.Tags
		}
		props[model.PropAzureRBACAuth] = or(p.RBAC, false)
		props[model.PropAzureSoftDelete] = or(p.SoftDelete, true)
		props[model.PropDeletionProtection] = or(p.PurgeProtection, false)
		props[model.PropEncrypted] = true
		networkProps(props, p.PublicNetworkAccess, p.ACLs)
	}
	if s.gap("Microsoft.Insights/diagnosticSettings/list", "key vaults", h.Name, d.diagnosticsErr) {
		logged := false
		for _, setting := range d.diagnostics {
			for _, l := range setting.Properties.Logs {
				audit := l.Category == "AuditEvent" || l.CategoryGroup == "audit" || l.CategoryGroup == "allLogs"
				logged = logged || audit && or(l.Enabled, false)
			}
		}
		props[model.PropLogging] = logged
	}
	node := s.add(model.NodeSecretStore, h, "Microsoft.KeyVault/vaults", true, props)
	if !read {
		return
	}
	r := rbac.Resource{Node: node, ID: strings.ToLower(h.ID), Type: model.NodeSecretStore, Kind: rbac.Vault,
		ByPolicy: !or(p.RBAC, false)}
	if r.ByPolicy {
		for _, a := range p.Policies {
			if !guid.MatchString(a.ObjectID) {
				continue
			}
			r.Policies = append(r.Policies, rbac.AccessPolicy{
				Principal: strings.ToLower(a.ObjectID), Secrets: slices.Clone(a.Permissions.Secrets)})
		}
	}
	s.access.resources = append(s.access.resources, r)
}
