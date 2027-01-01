package azure

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const (
	webVersion      = "2024-04-01"
	appsVersion     = "2025-01-01"
	instanceVersion = "2023-05-01"
	maxImage        = 512
)

type siteProps struct {
	HTTPSOnly           *bool  `json:"httpsOnly"`
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	DefaultHostName     string `json:"defaultHostName"`
	State               string `json:"state"`
}

type restriction struct {
	Address  string `json:"ipAddress"`
	Action   string `json:"action"`
	Priority int    `json:"priority"`
}

type siteConfig struct {
	Properties struct {
		MinTLS        string        `json:"minTlsVersion"`
		FTPS          string        `json:"ftpsState"`
		Debugging     *bool         `json:"remoteDebuggingEnabled"`
		LinuxFx       string        `json:"linuxFxVersion"`
		Restrictions  []restriction `json:"ipSecurityRestrictions"`
		DefaultAction string        `json:"ipSecurityRestrictionsDefaultAction"`
	} `json:"properties"`
}

// restrictionsOpen says whether an app's access restrictions let any address
// in: the first entry that names every address decides, else the default.
func restrictionsOpen(list []restriction, fallback string) bool {
	sorted := slices.Clone(list)
	slices.SortStableFunc(sorted, func(a, b restriction) int { return cmp.Compare(a.Priority, b.Priority) })
	allows := false
	for _, r := range sorted {
		allow := strings.EqualFold(r.Action, "Allow")
		if r.Address == "Any" || r.Address == "0.0.0.0/0" {
			return allow
		}
		allows = allows || allow
	}
	if fallback != "" {
		return !strings.EqualFold(fallback, "Deny")
	}
	// A list that allows some addresses refuses the others.
	return !allows
}

func (s *scan) apps(ctx context.Context) {
	s.sites(ctx)
	s.containerApps(ctx)
}

func (s *scan) sites(ctx context.Context) {
	sites, _ := listed[siteProps](ctx, s, "Microsoft.Web/sites", webVersion)
	type answer struct {
		config siteConfig
		err    error
	}
	configs := each(ctx, sites, func(ctx context.Context, a item[siteProps]) answer {
		var r answer
		r.err = s.c.get(ctx, "Microsoft.Web/sites/config/web/get", a.ID+"/config/web", webVersion, &r.config)
		return r
	})
	for i, site := range sites {
		p := site.Properties
		props := map[string]any{}
		set(props, model.PropTLSRequired, p.HTTPSOnly)
		var endpoint *bool
		if p.PublicNetworkAccess == "" || strings.EqualFold(p.PublicNetworkAccess, "Enabled") {
			endpoint = ptr(true)
		} else if strings.EqualFold(p.PublicNetworkAccess, "Disabled") {
			endpoint = ptr(false)
		}
		set(props, model.PropPublicEndpoint, endpoint)
		if p.State != "" {
			props[model.PropStatus] = lower(p.State)
			props[model.PropRunning] = strings.EqualFold(p.State, "Running")
		}
		c := configs[i].config.Properties
		read := s.gap("Microsoft.Web/sites/config/web/get", "apps", site.Name, configs[i].err) && configs[i].err == nil
		image := ""
		if read {
			if v, ok := tlsVersion(c.MinTLS); ok {
				props[model.PropMinTLS] = v
			}
			if c.FTPS != "" {
				props[model.PropAzurePlainFTP] = strings.EqualFold(c.FTPS, "AllAllowed")
			}
			set(props, model.PropAzureRemoteDebug, c.Debugging)
			if name, ok := strings.CutPrefix(c.LinuxFx, "DOCKER|"); ok {
				image = model.Short(name, maxImage)
				props[model.PropImage] = image
				props[model.PropImages] = []string{image}
			}
		}
		node := s.add(model.NodeFunction, site.head, "Microsoft.Web/sites", true, props)
		if image != "" {
			s.image(node, image)
		}
		if p.DefaultHostName != "" {
			s.access.hostnames[strings.ToLower(p.DefaultHostName)] = node
		}
		switch {
		case endpoint == nil:
		case !*endpoint:
			s.b.Set(node, model.PropExposed, false)
		case !read:
		case restrictionsOpen(c.Restrictions, c.DefaultAction):
			ports := []string{"tcp/443"}
			if !or(p.HTTPSOnly, true) {
				ports = []string{"tcp/80", "tcp/443"}
			}
			s.b.Set(node, model.PropExposed, true)
			s.b.Set(node, model.PropOpenPorts, ports)
			s.b.Set(node, model.PropExposureReason, "has a public host name and no access restriction")
			s.b.Link(model.InternetID, model.EdgeExposes, node,
				map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
		default:
			s.b.Set(node, model.PropExposed, false)
		}
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(site.ID), Type: model.NodeFunction, Kind: rbac.Site,
			Holds: s.holds(node, site.head),
		})
	}
}

// image links a workload to the image it runs. An image named without a digest
// is known only by its reference.
func (s *scan) image(node, reference string) {
	id := "image:ref:" + reference
	if _, digest, ok := strings.Cut(reference, "@"); ok && strings.HasPrefix(digest, "sha256:") {
		id = model.ImageNodeID(digest)
	}
	s.b.Add(model.Node{ID: id, Type: model.NodeImage, Label: reference,
		Properties: map[string]any{model.PropImage: reference}})
	s.b.Link(node, model.EdgeUsesImage, id, nil)
}

type envVar struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// environment gives the variables that have a value of their own, in the form
// the secret check reads. The values are kept only until it has run.
func environment(vars []envVar) []string {
	var out []string
	for _, v := range vars {
		if v.Value != nil && *v.Value != "" {
			out = append(out, model.Short(v.Name, maxName)+"="+*v.Value)
		}
	}
	return out
}

type containerAppProps struct {
	EnvironmentID string `json:"managedEnvironmentId"`
	LegacyID      string `json:"environmentId"`
	Configuration *struct {
		Ingress *struct {
			External      *bool `json:"external"`
			AllowInsecure *bool `json:"allowInsecure"`
			Restrictions  []struct {
				Action string `json:"action"`
				Range  string `json:"ipAddressRange"`
			} `json:"ipSecurityRestrictions"`
		} `json:"ingress"`
	} `json:"configuration"`
	Template *struct {
		Containers []struct {
			Image string   `json:"image"`
			Env   []envVar `json:"env"`
		} `json:"containers"`
	} `json:"template"`
}

type environmentProps struct {
	VNet *struct {
		Internal *bool `json:"internal"`
	} `json:"vnetConfiguration"`
}

func (s *scan) containerApps(ctx context.Context) {
	apps, _ := listed[containerAppProps](ctx, s, "Microsoft.App/containerApps", appsVersion)
	if len(apps) == 0 {
		return
	}
	environments, _ := listed[environmentProps](ctx, s, "Microsoft.App/managedEnvironments", appsVersion)
	internal := map[string]bool{}
	for _, e := range environments {
		internal[strings.ToLower(e.ID)] = e.Properties.VNet != nil && or(e.Properties.VNet.Internal, false)
	}
	for _, a := range apps {
		p := a.Properties
		var images, env []string
		if p.Template != nil {
			for _, c := range p.Template.Containers {
				if c.Image != "" {
					images = append(images, model.Short(c.Image, maxImage))
				}
				env = append(env, environment(c.Env)...)
			}
		}
		props := map[string]any{}
		if len(images) > 0 {
			props[model.PropImage], props[model.PropImages] = images[0], images
		}
		node := s.add(model.NodeWorkload, a.head, "Microsoft.App/containerApps", true, props)
		for _, image := range images {
			s.image(node, image)
		}
		workload.AddSecrets(s.b, node, node, env)
		clear(env)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(a.ID), Type: model.NodeWorkload, Kind: rbac.ContainerApp,
			Holds: s.holds(node, a.head),
		})
		if p.Configuration == nil {
			continue
		}
		in := p.Configuration.Ingress
		if in == nil || !or(in.External, false) {
			s.b.Set(node, model.PropExposed, false)
			continue
		}
		s.b.Set(node, model.PropTLSRequired, !or(in.AllowInsecure, false))
		isInternal, known := internal[strings.ToLower(cmp.Or(p.EnvironmentID, p.LegacyID))]
		// A list of addresses to allow refuses all others.
		restricted := slices.ContainsFunc(in.Restrictions, func(r struct {
			Action string `json:"action"`
			Range  string `json:"ipAddressRange"`
		}) bool {
			return strings.EqualFold(r.Action, "Allow") && r.Range != "0.0.0.0/0"
		})
		switch {
		case restricted || known && isInternal:
			s.b.Set(node, model.PropExposed, false)
		case known:
			ports := []string{"tcp/443"}
			if or(in.AllowInsecure, false) {
				ports = []string{"tcp/80", "tcp/443"}
			}
			s.b.Set(node, model.PropExposed, true)
			s.b.Set(node, model.PropOpenPorts, ports)
			s.b.Set(node, model.PropExposureReason, "has external ingress with no list of allowed addresses")
			s.b.Link(model.InternetID, model.EdgeExposes, node,
				map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
		}
	}
}

type containerGroupProps struct {
	Containers []struct {
		Properties struct {
			Image string   `json:"image"`
			Env   []envVar `json:"environmentVariables"`
		} `json:"properties"`
	} `json:"containers"`
	Address *struct {
		Type  string `json:"type"`
		IP    string `json:"ip"`
		Ports []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
	} `json:"ipAddress"`
}

func (s *scan) containers(ctx context.Context) {
	groups, _ := listed[containerGroupProps](ctx, s, "Microsoft.ContainerInstance/containerGroups", instanceVersion)
	for _, g := range groups {
		p := g.Properties
		var images, env []string
		for _, c := range p.Containers {
			if c.Properties.Image != "" {
				images = append(images, model.Short(c.Properties.Image, maxImage))
			}
			env = append(env, environment(c.Properties.Env)...)
		}
		props := map[string]any{}
		if len(images) > 0 {
			props[model.PropImage], props[model.PropImages] = images[0], images
		}
		var let open
		public := p.Address != nil && strings.EqualFold(p.Address.Type, "Public")
		if public {
			for _, port := range p.Address.Ports {
				if port.Port > 0 {
					let = let.or(onePort(cmp.Or(port.Protocol, "TCP"), port.Port))
				}
			}
			props[model.PropPublicIP] = model.Short(p.Address.IP, 64)
		}
		props[model.PropPublicEndpoint] = public
		props[model.PropExposed] = !let.empty()
		node := s.add(model.NodeWorkload, g.head, "Microsoft.ContainerInstance/containerGroups", true, props)
		if !let.empty() {
			ports := let.list()
			s.b.Set(node, model.PropOpenPorts, ports)
			s.b.Set(node, model.PropExposureReason, "has a public address with open ports")
			s.b.Link(model.InternetID, model.EdgeExposes, node,
				map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
		}
		for _, image := range images {
			s.image(node, image)
		}
		workload.AddSecrets(s.b, node, node, env)
		clear(env)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(g.ID), Type: model.NodeWorkload, Kind: rbac.ContainerGroup,
			Holds: s.holds(node, g.head), Assigned: assigned(g.head),
		})
	}
}
