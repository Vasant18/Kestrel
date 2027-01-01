package azure

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	sqlVersion      = "2023-08-01"
	postgresVersion = "2024-08-01"
	mysqlVersion    = "2023-12-30"
	cosmosVersion   = "2024-11-15"
)

type firewallRule struct {
	Properties struct {
		Start string `json:"startIpAddress"`
		End   string `json:"endIpAddress"`
	} `json:"properties"`
}

// ranges sums up the firewall of a database server: the ranges it names,
// whether they amount to the whole internet, and whether it lets in the
// resources of any Azure customer, which the range of one zero address means.
func ranges(rules []firewallRule) (allowed []string, anyAddress, azureServices bool) {
	type r struct{ from, to uint64 }
	var all []r
	for _, rule := range rules {
		from, err1 := netip.ParseAddr(rule.Properties.Start)
		to, err2 := netip.ParseAddr(rule.Properties.End)
		if err1 != nil || err2 != nil || !from.Is4() || !to.Is4() {
			continue
		}
		a, b := from.As4(), to.As4()
		x := r{uint64(binary.BigEndian.Uint32(a[:])), uint64(binary.BigEndian.Uint32(b[:]))}
		if x.from == 0 && x.to == 0 {
			azureServices = true
			continue
		}
		if x.from <= x.to {
			all = append(all, x)
			allowed = append(allowed, from.String()+"-"+to.String())
		}
	}
	// Half the internet or more is taken as all of it.
	slices.SortFunc(all, func(a, b r) int { return int(int64(a.from) - int64(b.from)) })
	var covered, end uint64
	for _, x := range all {
		if x.to+1 > end {
			covered += x.to + 1 - max(x.from, end)
			end = x.to + 1
		}
	}
	slices.Sort(allowed)
	return allowed, covered >= 1<<31, azureServices
}

// reachable settles exposure from the public endpoint and the firewall. rules
// is only believed when haveRules.
func (s *scan) reachable(node string, endpoint *bool, haveRules bool, rules []firewallRule, port string) {
	allowed, all, services := ranges(rules)
	if haveRules {
		s.b.Set(node, model.PropAllowedCIDRs, orEmpty(allowed))
		s.b.Set(node, model.PropAzureServicesAllowed, services && (endpoint == nil || *endpoint))
	}
	switch {
	case endpoint == nil:
	case !*endpoint:
		s.b.Set(node, model.PropExposed, false)
	case !haveRules:
	case all:
		s.exposeService(node, port, "has a public endpoint and its firewall lets any address connect")
	default:
		s.b.Set(node, model.PropExposed, false)
	}
}

// exposeService marks a service that answers any address on the internet.
func (s *scan) exposeService(node, port, reason string) {
	s.b.Set(node, model.PropExposed, true)
	s.b.Set(node, model.PropOpenPorts, []string{port})
	s.b.Set(node, model.PropExposureReason, reason)
	s.b.Link(model.InternetID, model.EdgeExposes, node,
		map[string]any{model.PropPorts: []string{port}, model.PropScope: model.ScopeInternet})
}

func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

type sqlProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	MinTLS              string `json:"minimalTlsVersion"`
}

type sqlDetail struct {
	rules    []firewallRule
	rulesErr error

	admins []struct {
		Properties struct {
			EntraOnly *bool `json:"azureADOnlyAuthentication"`
		} `json:"properties"`
	}
	adminsErr error

	audit struct {
		Properties struct {
			State   string `json:"state"`
			Days    *int   `json:"retentionDays"`
			Storage string `json:"storageEndpoint"`
		} `json:"properties"`
	}
	auditErr error

	protector struct {
		Properties struct {
			Type string `json:"serverKeyType"`
		} `json:"properties"`
	}
	protectorErr error

	databases []item[struct{}]
	tde       []*string // state of each database
	tdeErr    []error
	listErr   error
}

func (s *scan) databases(ctx context.Context) {
	s.sqlServers(ctx)
	s.flexibleServers(ctx, "Microsoft.DBforPostgreSQL", "postgres", "tcp/5432", postgresVersion, "ssl_min_protocol_version")
	s.flexibleServers(ctx, "Microsoft.DBforMySQL", "mysql", "tcp/3306", mysqlVersion, "tls_version")
	s.cosmos(ctx)
}

func (s *scan) sqlServers(ctx context.Context) {
	servers, _ := listed[sqlProps](ctx, s, "Microsoft.Sql/servers", sqlVersion)
	details := each(ctx, servers, func(ctx context.Context, a item[sqlProps]) *sqlDetail {
		d := &sqlDetail{}
		d.rules, d.rulesErr = under[firewallRule](ctx, s, "Microsoft.Sql/firewallRules/list", a.ID+"/firewallRules", sqlVersion)
		d.admins, d.adminsErr = under[struct {
			Properties struct {
				EntraOnly *bool `json:"azureADOnlyAuthentication"`
			} `json:"properties"`
		}](ctx, s, "Microsoft.Sql/administrators/list", a.ID+"/administrators", sqlVersion)
		d.auditErr = s.c.get(ctx, "Microsoft.Sql/auditingSettings/get", a.ID+"/auditingSettings/default", sqlVersion, &d.audit)
		d.protectorErr = s.c.get(ctx, "Microsoft.Sql/encryptionProtector/get", a.ID+"/encryptionProtector/current", sqlVersion, &d.protector)
		d.databases, d.listErr = under[item[struct{}]](ctx, s, "Microsoft.Sql/databases/list", a.ID+"/databases", sqlVersion)
		d.databases = slices.DeleteFunc(d.databases, func(db item[struct{}]) bool { return strings.EqualFold(db.Name, "master") })
		for _, db := range d.databases {
			var tde struct {
				Properties struct {
					State string `json:"state"`
				} `json:"properties"`
			}
			err := s.c.get(ctx, "Microsoft.Sql/transparentDataEncryption/get", db.ID+"/transparentDataEncryption/current", sqlVersion, &tde)
			var state *string
			if err == nil {
				state = &tde.Properties.State
			}
			d.tde, d.tdeErr = append(d.tde, state), append(d.tdeErr, err)
		}
		return d
	})
	for i, server := range servers {
		s.sqlServer(server, details[i])
	}
}

func (s *scan) sqlServer(server item[sqlProps], d *sqlDetail) {
	p := server.Properties
	// The service encrypts every connection.
	props := map[string]any{model.PropEngine: "sqlserver", model.PropTLSRequired: true}
	endpoint := ptr(!strings.EqualFold(p.PublicNetworkAccess, "Disabled"))
	props[model.PropPublicEndpoint] = *endpoint
	if v, ok := tlsVersion(p.MinTLS); ok {
		props[model.PropMinTLS] = v
	} else if p.MinTLS == "" || strings.EqualFold(p.MinTLS, "None") {
		props[model.PropMinTLS] = 1.0
	}
	if s.gap("Microsoft.Sql/administrators/list", "SQL servers", server.Name, d.adminsErr) {
		props[model.PropAzureEntraAdmin] = len(d.admins) > 0
		only := len(d.admins) > 0 && or(d.admins[0].Properties.EntraOnly, false)
		props[model.PropAzureEntraOnly] = only
	}
	if s.gap("Microsoft.Sql/auditingSettings/get", "SQL servers", server.Name, d.auditErr) && d.auditErr == nil {
		a := d.audit.Properties
		on := strings.EqualFold(a.State, "Enabled")
		props[model.PropLogging] = on
		// Only records in a storage account are kept by this setting.
		if on && a.Storage != "" && a.Days != nil {
			props[model.PropAzureAuditDays] = *a.Days
		}
	}
	var customer *bool
	if s.gap("Microsoft.Sql/encryptionProtector/get", "SQL servers", server.Name, d.protectorErr) && d.protector.Properties.Type != "" {
		customer = ptr(strings.EqualFold(d.protector.Properties.Type, "AzureKeyVault"))
	}
	set(props, model.PropCustomerKey, customer)
	node := s.add(model.NodeDatabase, server.head, "Microsoft.Sql/servers", true, props)
	haveRules := s.gap("Microsoft.Sql/firewallRules/list", "SQL servers", server.Name, d.rulesErr)
	s.reachable(node, endpoint, haveRules, d.rules, "tcp/1433")

	s.gap("Microsoft.Sql/databases/list", "SQL servers", server.Name, d.listErr)
	for i, db := range d.databases {
		dprops := map[string]any{model.PropEngine: "sqlserver"}
		if d.tde[i] != nil && *d.tde[i] != "" {
			dprops[model.PropEncrypted] = strings.EqualFold(*d.tde[i], "Enabled")
		} else {
			s.gap("Microsoft.Sql/transparentDataEncryption/get", "databases", server.Name+"/"+db.Name, d.tdeErr[i])
		}
		set(dprops, model.PropCustomerKey, customer)
		h := db.head
		h.Location, h.Name = server.Location, server.Name+"/"+db.Name
		s.add(model.NodeDatabase, h, "Microsoft.Sql/servers/databases", false, dprops)
	}
}

type flexibleProps struct {
	Network *struct {
		PublicNetworkAccess string `json:"publicNetworkAccess"`
	} `json:"network"`
	Auth *struct {
		Password string `json:"passwordAuth"`
		Entra    string `json:"activeDirectoryAuth"`
	} `json:"authConfig"`
	Encryption *struct {
		Type string `json:"type"`
	} `json:"dataEncryption"`
	Backup *struct {
		Days *int `json:"backupRetentionDays"`
	} `json:"backup"`
}

type flexibleDetail struct {
	rules           []firewallRule
	rulesErr        error
	required, least *string
	requiredErr     error
	leastErr        error
	admins          []struct{}
	adminsAsked     bool
	adminsErr       error
}

// flexibleServers reads the PostgreSQL and MySQL servers, which differ only in
// the name of one setting.
func (s *scan) flexibleServers(ctx context.Context, namespace, engine, port, version, minName string) {
	kind := namespace + "/flexibleServers"
	configOp, rulesOp := namespace+"/configurations/get", namespace+"/firewallRules/list"
	servers, _ := listed[flexibleProps](ctx, s, kind, version)
	details := each(ctx, servers, func(ctx context.Context, a item[flexibleProps]) flexibleDetail {
		var d flexibleDetail
		d.rules, d.rulesErr = under[firewallRule](ctx, s, rulesOp, a.ID+"/firewallRules", version)
		config := func(name string) (*string, error) {
			var c struct {
				Properties struct {
					Value *string `json:"value"`
				} `json:"properties"`
			}
			err := s.c.get(ctx, configOp, a.ID+"/configurations/"+name, version, &c)
			return c.Properties.Value, err
		}
		d.required, d.requiredErr = config("require_secure_transport")
		d.least, d.leastErr = config(minName)
		// PostgreSQL lists its Entra administrators apart from the setting that
		// turns Entra sign-in on, and has none to list while that is off.
		if engine == "postgres" && (a.Properties.Auth == nil || !strings.EqualFold(a.Properties.Auth.Entra, "Disabled")) {
			d.adminsAsked = true
			d.admins, d.adminsErr = under[struct{}](ctx, s, namespace+"/administrators/list", a.ID+"/administrators", version)
		}
		return d
	})
	for i, server := range servers {
		p, d := server.Properties, details[i]
		props := map[string]any{model.PropEngine: engine, model.PropEncrypted: true}
		var endpoint *bool
		if p.Network != nil {
			endpoint = enabled(p.Network.PublicNetworkAccess)
		}
		set(props, model.PropPublicEndpoint, endpoint)
		if p.Encryption != nil && p.Encryption.Type != "" {
			props[model.PropCustomerKey] = strings.EqualFold(p.Encryption.Type, "AzureKeyVault")
		} else {
			props[model.PropCustomerKey] = false
		}
		if d.adminsAsked {
			if s.gap(namespace+"/administrators/list", "servers", server.Name, d.adminsErr) && d.adminsErr == nil {
				props[model.PropAzureEntraAdmin] = len(d.admins) > 0
			}
		}
		if p.Auth != nil {
			if on := enabled(p.Auth.Entra); engine == "postgres" && on != nil && !*on {
				props[model.PropAzureEntraAdmin] = false
			}
			if on := enabled(p.Auth.Password); on != nil {
				props[model.PropAzureEntraOnly] = !*on
			}
		}
		if p.Backup != nil && p.Backup.Days != nil {
			props[model.PropBackupDays], props[model.PropBackup] = *p.Backup.Days, *p.Backup.Days > 0
		}
		s.gap(configOp, "servers", server.Name, d.requiredErr)
		if d.required != nil {
			props[model.PropTLSRequired] = strings.EqualFold(*d.required, "on")
		}
		s.gap(configOp, "servers", server.Name, d.leastErr)
		if d.least != nil {
			if v, ok := lowestTLS(*d.least); ok {
				props[model.PropMinTLS] = v
			}
		}
		node := s.add(model.NodeDatabase, server.head, kind, true, props)
		s.reachable(node, endpoint, s.gap(rulesOp, "servers", server.Name, d.rulesErr), d.rules, port)
	}
}

// lowestTLS reads "TLSv1.2" or a list such as "TLSv1.2,TLSv1.3".
func lowestTLS(value string) (lowest float64, ok bool) {
	for _, part := range strings.Split(value, ",") {
		v, good := tlsVersion(strings.TrimSpace(part))
		if good && (!ok || v < lowest) {
			lowest, ok = v, true
		}
	}
	return lowest, ok
}

type cosmosProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	IPRules             []struct {
		Address string `json:"ipAddressOrRange"`
	} `json:"ipRules"`
	VNetFilter   *bool  `json:"isVirtualNetworkFilterEnabled"`
	NoLocalAuth  *bool  `json:"disableLocalAuth"`
	MinTLS       string `json:"minimalTlsVersion"`
	KeyVaultKey  string `json:"keyVaultKeyUri"`
	BackupPolicy *struct {
		Type string `json:"type"`
	} `json:"backupPolicy"`
}

func (s *scan) cosmos(ctx context.Context) {
	accounts, _ := listed[cosmosProps](ctx, s, "Microsoft.DocumentDB/databaseAccounts", cosmosVersion)
	for _, a := range accounts {
		p := a.Properties
		local := !or(p.NoLocalAuth, false)
		props := map[string]any{model.PropEngine: "cosmosdb", model.PropEncrypted: true,
			model.PropCustomerKey: p.KeyVaultKey != "", model.PropLocalAuth: local,
			model.PropTLSRequired: true}
		if p.MinTLS != "" {
			// "Tls", "Tls11" and "Tls12".
			if v, ok := cosmosTLS(p.MinTLS); ok {
				props[model.PropMinTLS] = v
			}
		}
		if p.BackupPolicy != nil {
			props[model.PropBackup] = true
		}
		endpoint := ptr(!strings.EqualFold(p.PublicNetworkAccess, "Disabled"))
		if strings.EqualFold(p.PublicNetworkAccess, "SecuredByPerimeter") {
			endpoint = nil
		}
		set(props, model.PropPublicEndpoint, endpoint)

		var allowed []string
		services := false
		for _, r := range p.IPRules {
			switch r.Address {
			case "0.0.0.0":
				services = true
			default:
				allowed = append(allowed, model.Short(r.Address, 64))
			}
		}
		all := len(p.IPRules) == 0 && !or(p.VNetFilter, false) || coversInternet(allowed)
		props[model.PropAllowedCIDRs] = orEmpty(allowed)
		props[model.PropAzureServicesAllowed] = services
		node := s.add(model.NodeDatabase, a.head, "Microsoft.DocumentDB/databaseAccounts", true, props)
		switch {
		case endpoint == nil:
		case *endpoint && all:
			s.b.Set(node, model.PropAzureAnyNetwork, true)
			s.exposeService(node, "tcp/443", "has a public endpoint and no firewall")
		default:
			s.b.Set(node, model.PropAzureAnyNetwork, false)
			s.b.Set(node, model.PropExposed, false)
		}
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: strings.ToLower(a.ID), Type: model.NodeDatabase, Kind: rbac.Cosmos,
			Keys: strings.ToLower(a.ID), LocalAuth: &local,
		})
	}
}

// cosmosTLS reads "Tls", "Tls11" and "Tls12".
func cosmosTLS(value string) (float64, bool) {
	rest, ok := strings.CutPrefix(strings.ToLower(value), "tls")
	if !ok {
		return 0, false
	}
	if rest == "" {
		return 1.0, true
	}
	n, err := strconv.Atoi(rest)
	return float64(n) / 10, err == nil && n >= 10 && n < 100
}
