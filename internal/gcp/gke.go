package gcp

// GKE clusters.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

type authorizedNetworks struct {
	Enabled bool `json:"enabled"`
	Blocks  []struct {
		CIDR string `json:"cidrBlock"`
	} `json:"cidrBlocks"`
}

type cluster struct {
	Name     string            `json:"name"`
	Location string            `json:"location"`
	Endpoint string            `json:"endpoint"`
	Status   string            `json:"status"`
	Version  string            `json:"currentMasterVersion"`
	Created  string            `json:"createTime"`
	Labels   map[string]string `json:"resourceLabels"`
	Private  struct {
		Nodes    bool `json:"enablePrivateNodes"`
		Endpoint bool `json:"enablePrivateEndpoint"`
	} `json:"privateClusterConfig"`
	Authorized authorizedNetworks `json:"masterAuthorizedNetworksConfig"`
	// The newer form of the two above.
	ControlPlane *struct {
		IP *struct {
			Enabled    *bool               `json:"enabled"`
			Public     *bool               `json:"enablePublicEndpoint"`
			Authorized *authorizedNetworks `json:"authorizedNetworksConfig"`
		} `json:"ipEndpointsConfig"`
		DNS struct {
			External bool `json:"allowExternalTraffic"`
		} `json:"dnsEndpointConfig"`
	} `json:"controlPlaneEndpointsConfig"`
	Network struct {
		PrivateNodes bool   `json:"defaultEnablePrivateNodes"`
		Datapath     string `json:"datapathProvider"`
	} `json:"networkConfig"`
	LegacyABAC       struct{ Enabled bool } `json:"legacyAbac"`
	WorkloadIdentity struct {
		Pool string `json:"workloadPool"`
	} `json:"workloadIdentityConfig"`
	NetworkPolicy struct{ Enabled bool } `json:"networkPolicy"`
	ShieldedNodes struct{ Enabled bool } `json:"shieldedNodes"`
	Database      struct {
		State   string `json:"state"`
		Current string `json:"currentState"`
	} `json:"databaseEncryption"`
	BinaryAuth struct {
		Enabled bool   `json:"enabled"`
		Mode    string `json:"evaluationMode"`
	} `json:"binaryAuthorization"`
	Autopilot      struct{ Enabled bool }   `json:"autopilot"`
	ReleaseChannel struct{ Channel string } `json:"releaseChannel"`
	MasterAuth     struct {
		Username string `json:"username"`
		Client   struct {
			Issue bool `json:"issueClientCertificate"`
		} `json:"clientCertificateConfig"`
	} `json:"masterAuth"`
	Logging string `json:"loggingService"`
	Pools   []struct {
		Config struct {
			ServiceAccount string `json:"serviceAccount"`
			Metadata       struct {
				Mode string `json:"mode"`
			} `json:"workloadMetadataConfig"`
		} `json:"config"`
		Management struct {
			Upgrade bool `json:"autoUpgrade"`
			Repair  bool `json:"autoRepair"`
		} `json:"management"`
	} `json:"nodePools"`
}

func (s *scan) readClusters(ctx context.Context) {
	const op = "container.clusters.list"
	err := pages(ctx, s.c, op, "container.googleapis.com", "/v1/projects/"+escaped(s.id)+"/locations/-/clusters", nil,
		func(page map[string]json.RawMessage) error {
			var found []cluster
			if raw, ok := page["clusters"]; ok {
				if err := decode(op, raw, &found); err != nil {
					return err
				}
			}
			s.inv.clusters = append(s.inv.clusters, found...)
			var missing []string
			if raw, ok := page["missingZones"]; ok {
				if err := decode(op, raw, &missing); err != nil {
					return err
				}
			}
			if len(missing) > 0 {
				s.gaps.Say("clusters in %s could not be listed", model.Short(strings.Join(missing, ", "), 200))
			}
			return nil
		})
	s.miss(op, "projects", s.id, err)
}

// controlPlane reports whether the API server has a public address, and whether
// any address may use it.
func (c *cluster) controlPlane() (public, open bool) {
	public = !c.Private.Endpoint
	allowed := &c.Authorized
	if c.ControlPlane != nil && c.ControlPlane.IP != nil {
		ip := c.ControlPlane.IP
		if ip.Public != nil {
			public = *ip.Public
		}
		if ip.Enabled != nil && !*ip.Enabled {
			public = false
		}
		if ip.Authorized != nil {
			allowed = ip.Authorized
		}
	}
	var sources []string
	for _, b := range allowed.Blocks[:min(len(allowed.Blocks), maxRanges)] {
		sources = append(sources, b.CIDR)
	}
	return public, public && (!allowed.Enabled || coversAll(sources))
}

func (s *scan) addClusters() {
	for i := range s.inv.clusters {
		c := &s.inv.clusters[i]
		public, open := c.controlPlane()
		cidrs := []string{}
		allowed := c.Authorized
		if c.ControlPlane != nil && c.ControlPlane.IP != nil && c.ControlPlane.IP.Authorized != nil {
			allowed = *c.ControlPlane.IP.Authorized
		}
		if allowed.Enabled {
			for _, b := range allowed.Blocks[:min(len(allowed.Blocks), 100)] {
				cidrs = append(cidrs, model.Short(b.CIDR, 64))
			}
		}
		props := map[string]any{
			model.PropTags:                tags(c.Labels),
			model.PropPublicEndpoint:      public,
			model.PropOpenPorts:           []string{},
			model.PropAllowedCIDRs:        cidrs,
			model.PropGCPWorkloadIdentity: c.WorkloadIdentity.Pool != "",
			model.PropGCPLegacyABAC:       c.LegacyABAC.Enabled,
			model.PropNetworkPolicy:       c.NetworkPolicy.Enabled || c.Network.Datapath == "ADVANCED_DATAPATH",
			model.PropGCPPrivateNodes:     c.Private.Nodes || c.Network.PrivateNodes,
			model.PropGCPShieldedNodes:    c.ShieldedNodes.Enabled || c.Autopilot.Enabled,
			model.PropCustomerKey:         c.Database.State == "ENCRYPTED" || c.Database.Current == "CURRENT_STATE_ENCRYPTED",
			model.PropGCPBinaryAuth:       c.BinaryAuth.Enabled || c.BinaryAuth.Mode != "" && c.BinaryAuth.Mode != "DISABLED" && c.BinaryAuth.Mode != "EVALUATION_MODE_UNSPECIFIED",
			model.PropGCPReleaseChannel:   c.ReleaseChannel.Channel != "" && c.ReleaseChannel.Channel != "UNSPECIFIED",
			model.PropGCPClientCert:       c.MasterAuth.Client.Issue,
			model.PropGCPBasicAuth:        c.MasterAuth.Username != "",
			model.PropLogging:             c.Logging != "" && c.Logging != "none",
			model.PropGCPDNSEndpoint:      c.ControlPlane != nil && c.ControlPlane.DNS.External,
		}
		if c.Endpoint != "" {
			props[model.PropEndpoint] = strings.ToLower(model.Short(c.Endpoint, 256))
		}
		if c.Version != "" {
			props[model.PropVersion] = model.Short(c.Version, 64)
		}
		if c.Status != "" {
			props[model.PropStatus] = strings.ToLower(model.Short(c.Status, 40))
		}
		created(props, c.Created)
		if len(c.Pools) > 0 {
			upgrade, repair, hidden, usesDefault := true, true, true, false
			for _, p := range c.Pools {
				upgrade = upgrade && p.Management.Upgrade
				repair = repair && p.Management.Repair
				hidden = hidden && p.Config.Metadata.Mode == "GKE_METADATA"
				account := p.Config.ServiceAccount
				usesDefault = usesDefault || account == "" || account == "default" || defaultComputeAccount.MatchString(account)
			}
			props[model.PropAutoUpdate], props[model.PropGCPAutoRepair] = upgrade, repair
			props[model.PropGCPMetadataServer] = hidden || c.Autopilot.Enabled
			props[model.PropGCPDefaultSA] = usesDefault
		}
		native := "//container.googleapis.com/projects/" + s.id + "/locations/" + c.Location + "/clusters/" + c.Name
		id := s.add(model.NodeCluster, native, c.Name, "container.googleapis.com/Cluster", c.Location, props)
		if open && !slices.Contains([]string{"STOPPING", "ERROR"}, c.Status) {
			s.b.Set(id, model.PropOpenPorts, []string{"tcp/443"})
			s.expose(id, []string{"tcp/443"}, "the control plane has a public address that any address may connect to", "")
		} else if public {
			s.notExposed(id, "the control plane only takes connections from authorised networks")
		} else {
			s.notExposed(id, "the control plane has no public address")
		}
		for _, machine := range s.facts.clusters[c.Location+"/"+c.Name] {
			s.b.Link(id, model.EdgeContains, machine, nil)
		}
	}
}
