package gcp

// Cloud SQL, BigQuery, Firestore and Spanner.

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	nativeSQL     = "sqladmin.googleapis.com/Instance"
	nativeReplica = "sqladmin.googleapis.com/ReadReplica"
	nativeDataset = "bigquery.googleapis.com/Dataset"
)

type sqlInstance struct {
	Name      string `json:"name"`
	Region    string `json:"region"`
	Version   string `json:"databaseVersion"`
	Type      string `json:"instanceType"`
	Created   string `json:"createTime"`
	Addresses []struct {
		Type string `json:"type"`
		IP   string `json:"ipAddress"`
	} `json:"ipAddresses"`
	Encryption *encryptionKey `json:"diskEncryptionConfiguration"`
	Settings   struct {
		IP struct {
			IPv4       bool `json:"ipv4Enabled"`
			Authorized []struct {
				Value string `json:"value"`
			} `json:"authorizedNetworks"`
			RequireSSL bool   `json:"requireSsl"`
			SSLMode    string `json:"sslMode"`
		} `json:"ipConfiguration"`
		Backup struct {
			Enabled     bool `json:"enabled"`
			PointInTime bool `json:"pointInTimeRecoveryEnabled"`
			BinaryLog   bool `json:"binaryLogEnabled"`
		} `json:"backupConfiguration"`
		DeletionProtection bool `json:"deletionProtectionEnabled"`
	} `json:"settings"`
}

type dataset struct {
	Reference struct {
		ID string `json:"datasetId"`
	} `json:"datasetReference"`
}

type datasetDetail struct {
	Location string            `json:"location"`
	Created  string            `json:"creationTime"` // milliseconds
	Labels   map[string]string `json:"labels"`
	Access   []struct {
		Role    string     `json:"role"`
		User    string     `json:"userByEmail"`
		Group   string     `json:"groupByEmail"`
		Domain  string     `json:"domain"`
		Special string     `json:"specialGroup"`
		Member  string     `json:"iamMember"`
		Cond    *condition `json:"condition"`
	} `json:"access"`
	Encryption *encryptionKey `json:"defaultEncryptionConfiguration"`

	id   string
	read bool
}

type firestoreDatabase struct {
	Name     string `json:"name"`
	Location string `json:"locationId"`
	Created  string `json:"createTime"`
	Delete   string `json:"deleteProtectionState"`
	PITR     string `json:"pointInTimeRecoveryEnablement"`
	CMEK     *struct {
		Key string `json:"kmsKeyName"`
	} `json:"cmekConfig"`
}

type spannerDatabase struct {
	Name       string         `json:"name"`
	Created    string         `json:"createTime"`
	Protected  bool           `json:"enableDropProtection"`
	Encryption *encryptionKey `json:"encryptionConfig"`
}

// The databases of this many Spanner instances are listed.
var maxSpannerInstances = 500

type dataInventory struct {
	sql       []sqlInstance
	datasets  []datasetDetail
	firestore []firestoreDatabase
	spanner   []spannerDatabase
}

func (s *scan) readData(ctx context.Context) {
	d := &s.inv.data
	project := "/projects/" + escaped(s.id)
	var wg sync.WaitGroup
	wg.Go(func() {
		found, err := list[sqlInstance](ctx, s.c, "sql.instances.list", "sqladmin.googleapis.com", "/v1"+project+"/instances", nil, "items")
		s.miss("cloudsql.instances.list", "projects", s.id, err)
		d.sql = found
	})
	wg.Go(func() { s.readDatasets(ctx) })
	wg.Go(func() {
		found, err := list[firestoreDatabase](ctx, s.c, "firestore.databases.list", "firestore.googleapis.com", "/v1"+project+"/databases", nil, "databases")
		s.miss("datastore.databases.list", "projects", s.id, err)
		d.firestore = found
	})
	wg.Go(func() {
		const host = "spanner.googleapis.com"
		instances, err := list[struct {
			Name string `json:"name"`
		}](ctx, s.c, "spanner.instances.list", host, "/v1"+project+"/instances", nil, "instances")
		s.miss("spanner.instances.list", "projects", s.id, err)
		if len(instances) > maxSpannerInstances {
			s.gaps.Say("only the databases of %d of %d Spanner instances were listed", maxSpannerInstances, len(instances))
		}
		for _, i := range instances[:min(len(instances), maxSpannerInstances)] {
			found, err := list[spannerDatabase](ctx, s.c, "spanner.databases.list", host,
				"/v1"+project+"/instances/"+url.PathEscape(last(i.Name))+"/databases", nil, "databases")
			s.miss("spanner.databases.list", "instances", last(i.Name), err)
			d.spanner = append(d.spanner, found...)
		}
	})
	wg.Wait()
}

func (s *scan) readDatasets(ctx context.Context) {
	const host = "bigquery.googleapis.com"
	base := "/bigquery/v2/projects/" + escaped(s.id) + "/datasets"
	listed, err := list[dataset](ctx, s.c, "bigquery.datasets.list", host, base, url.Values{"all": {"true"}}, "datasets")
	s.miss("bigquery.datasets.get", "projects", s.id, err)
	out := make([]datasetDetail, len(listed))
	for i := range listed {
		out[i].id = listed[i].Reference.ID
	}
	detail(ctx, s, "datasets", ptrs(out), func(ctx context.Context, d *datasetDetail) {
		id := d.id
		var found datasetDetail
		err := s.c.getJSON(ctx, "bigquery.datasets.get", host, base+"/"+url.PathEscape(id), url.Values{"accessPolicyVersion": {"3"}}, &found)
		s.miss("bigquery.datasets.get", "datasets", id, err)
		if err == nil {
			found.id, found.read = id, true
			*d = found
		}
	})
	s.inv.data.datasets = out
}

// policy turns the access list of a dataset into bindings.
func (d *datasetDetail) policy(project string) *policy {
	if !d.read {
		return nil
	}
	p := &policy{}
	for _, a := range d.Access {
		role := a.Role
		switch role {
		case "OWNER":
			role = "roles/bigquery.dataOwner"
		case "WRITER":
			role = "roles/bigquery.dataEditor"
		case "READER":
			role = "roles/bigquery.dataViewer"
		}
		member := ""
		switch {
		case a.Member != "":
			member = a.Member
		case strings.HasSuffix(a.User, ".gserviceaccount.com"):
			member = "serviceAccount:" + a.User
		case a.User != "":
			member = "user:" + a.User
		case a.Group != "":
			member = "group:" + a.Group
		case a.Domain != "":
			member = "domain:" + a.Domain
		case a.Special == "allAuthenticatedUsers":
			member = a.Special
		case a.Special == "projectOwners":
			member = "projectOwner:" + project
		case a.Special == "projectWriters":
			member = "projectEditor:" + project
		case a.Special == "projectReaders":
			member = "projectViewer:" + project
		}
		// Entries for views and routines give no principal anything.
		if member != "" && role != "" {
			p.Bindings = append(p.Bindings, binding{Role: role, Members: []string{member}, Condition: a.Cond})
		}
	}
	return p
}

var sqlEngines = []struct {
	prefix, engine string
	port           string
}{{"MYSQL", "mysql", "tcp/3306"}, {"POSTGRES", "postgres", "tcp/5432"}, {"SQLSERVER", "sqlserver", "tcp/1433"}}

func (s *scan) addData() {
	for i := range s.inv.data.sql {
		s.addSQL(&s.inv.data.sql[i])
	}
	for i := range s.inv.data.datasets {
		d := &s.inv.data.datasets[i]
		props := map[string]any{model.PropEncrypted: true}
		if d.read {
			props[model.PropCustomerKey] = d.Encryption != nil && d.Encryption.KMSKey != ""
			props[model.PropTags] = tags(d.Labels)
			if ms, err := strconv.ParseInt(d.Created, 10, 64); err == nil && ms > 0 {
				props[model.PropCreatedAt] = model.FormatTime(time.UnixMilli(ms))
			}
		}
		id := s.add(model.NodeDatabase, "//bigquery.googleapis.com/projects/"+s.id+"/datasets/"+d.id, d.id, nativeDataset, d.Location, props)
		s.resource(id, tDataset, d.policy(s.id))
	}
	for _, d := range s.inv.data.firestore {
		props := map[string]any{
			model.PropEncrypted:          true,
			model.PropCustomerKey:        d.CMEK != nil && d.CMEK.Key != "",
			model.PropDeletionProtection: d.Delete == "DELETE_PROTECTION_ENABLED",
			model.PropGCPPointInTime:     d.PITR == "POINT_IN_TIME_RECOVERY_ENABLED",
		}
		created(props, d.Created)
		id := s.add(model.NodeDatabase, "//firestore.googleapis.com/"+d.Name, last(d.Name), "firestore.googleapis.com/Database", d.Location, props)
		s.resource(id, tFirestore, nil)
	}
	for _, d := range s.inv.data.spanner {
		props := map[string]any{
			model.PropEncrypted:          true,
			model.PropCustomerKey:        d.Encryption != nil && d.Encryption.KMSKey != "",
			model.PropDeletionProtection: d.Protected,
		}
		created(props, d.Created)
		id := s.add(model.NodeDatabase, "//spanner.googleapis.com/"+d.Name, last(d.Name), "spanner.googleapis.com/Database", "", props)
		s.resource(id, tSpanner, nil)
	}
}

func (s *scan) addSQL(i *sqlInstance) {
	ip := &i.Settings.IP
	public := ip.IPv4
	address := ""
	for _, a := range i.Addresses {
		if a.Type == "PRIMARY" {
			public, address = true, a.IP
		}
	}
	cidrs, sources := []string{}, []string{}
	for _, n := range ip.Authorized[:min(len(ip.Authorized), maxRanges)] {
		sources = append(sources, n.Value)
		if len(cidrs) < 200 {
			cidrs = append(cidrs, model.Short(n.Value, 64))
		}
	}
	open := coversAll(sources)
	slices.Sort(cidrs)
	props := map[string]any{
		model.PropEncrypted:          true,
		model.PropCustomerKey:        i.Encryption != nil && i.Encryption.KMSKey != "",
		model.PropPublicEndpoint:     public,
		model.PropAllowedCIDRs:       cidrs,
		model.PropTLSRequired:        ip.RequireSSL || ip.SSLMode == "ENCRYPTED_ONLY" || ip.SSLMode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED",
		model.PropBackup:             i.Settings.Backup.Enabled,
		model.PropGCPPointInTime:     i.Settings.Backup.PointInTime || i.Settings.Backup.BinaryLog,
		model.PropDeletionProtection: i.Settings.DeletionProtection,
		model.PropOpenPorts:          []string{},
	}
	if address != "" {
		props[model.PropPublicIP] = model.Short(address, 64)
	}
	created(props, i.Created)
	var port string
	for _, e := range sqlEngines {
		if strings.HasPrefix(i.Version, e.prefix) {
			props[model.PropEngine], port = e.engine, e.port
		}
	}
	native := nativeSQL
	if i.Type == "READ_REPLICA_INSTANCE" {
		native = nativeReplica
	}
	id := s.add(model.NodeDatabase, "//sqladmin.googleapis.com/projects/"+s.id+"/instances/"+i.Name, i.Name, native, i.Region, props)
	s.resource(id, tSQL, nil)
	switch {
	case public && open:
		list := []string{"all"}
		if port != "" {
			list = []string{port}
		}
		s.b.Set(id, model.PropOpenPorts, list)
		s.expose(id, list, "a public address that any address may connect to", "")
	case public:
		s.notExposed(id, "a public address that only listed networks and the Cloud SQL connectors reach")
	default:
		s.notExposed(id, "it has no public address")
	}
}
