package aws

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

type dbInstance struct {
	ID         string   `xml:"DBInstanceIdentifier"`
	ARN        string   `xml:"DBInstanceArn"`
	Engine     string   `xml:"Engine"`
	Public     *bool    `xml:"PubliclyAccessible"`
	Encrypted  *bool    `xml:"StorageEncrypted"`
	Key        string   `xml:"KmsKeyId"`
	Retention  *int     `xml:"BackupRetentionPeriod"`
	MultiAZ    *bool    `xml:"MultiAZ"`
	Protected  *bool    `xml:"DeletionProtection"`
	AutoUpdate *bool    `xml:"AutoMinorVersionUpgrade"`
	IAMAuth    *bool    `xml:"IAMDatabaseAuthenticationEnabled"`
	Cluster    string   `xml:"DBClusterIdentifier"`
	Created    string   `xml:"InstanceCreateTime"`
	Port       int      `xml:"Endpoint>Port"`
	Groups     []string `xml:"VpcSecurityGroups>VpcSecurityGroupMembership>VpcSecurityGroupId"`
	Subnets    []string `xml:"DBSubnetGroup>Subnets>Subnet>SubnetIdentifier"`
}

type dbCluster struct {
	ID        string `xml:"DBClusterIdentifier"`
	ARN       string `xml:"DBClusterArn"`
	Engine    string `xml:"Engine"`
	Encrypted *bool  `xml:"StorageEncrypted"`
	Key       string `xml:"KmsKeyId"`
	Retention *int   `xml:"BackupRetentionPeriod"`
	Protected *bool  `xml:"DeletionProtection"`
	IAMAuth   *bool  `xml:"IAMDatabaseAuthenticationEnabled"`
	Created   string `xml:"ClusterCreateTime"`
}

type dbSnapshot struct {
	name, arn, created string
	encrypted          *bool
	public             *bool
	others             bool
}

type rdsAttribute struct {
	Name   string   `xml:"AttributeName"`
	Values []string `xml:"AttributeValues>AttributeValue"`
}

func (s *scan) readRDS(ctx context.Context, region string) apply {
	type instancePage struct {
		Items []dbInstance `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
		Next  string       `xml:"DescribeDBInstancesResult>Marker"`
	}
	type clusterPage struct {
		Items []dbCluster `xml:"DescribeDBClustersResult>DBClusters>DBCluster"`
		Next  string      `xml:"DescribeDBClustersResult>Marker"`
	}
	type snapshotPage struct {
		Items []struct {
			ID        string `xml:"DBSnapshotIdentifier"`
			ARN       string `xml:"DBSnapshotArn"`
			Encrypted *bool  `xml:"Encrypted"`
			Created   string `xml:"SnapshotCreateTime"`
		} `xml:"DescribeDBSnapshotsResult>DBSnapshots>DBSnapshot"`
		Next string `xml:"DescribeDBSnapshotsResult>Marker"`
	}
	type clusterSnapshotPage struct {
		Items []struct {
			ID        string `xml:"DBClusterSnapshotIdentifier"`
			ARN       string `xml:"DBClusterSnapshotArn"`
			Encrypted *bool  `xml:"StorageEncrypted"`
			Created   string `xml:"SnapshotCreateTime"`
		} `xml:"DescribeDBClusterSnapshotsResult>DBClusterSnapshots>DBClusterSnapshot"`
		Next string `xml:"DescribeDBClusterSnapshotsResult>Marker"`
	}
	instances := list(ctx, s, region, "rds:DescribeDBInstances", nil, func(p *instancePage) ([]dbInstance, string) { return p.Items, p.Next })
	s.fail("rds:DescribeDBInstances", "regions", region, instances.err)
	clusters := list(ctx, s, region, "rds:DescribeDBClusters", nil, func(p *clusterPage) ([]dbCluster, string) { return p.Items, p.Next })
	s.fail("rds:DescribeDBClusters", "regions", region, clusters.err)

	// Only snapshots made by hand can be shared.
	manual := url.Values{"SnapshotType": {"manual"}}
	own := list(ctx, s, region, "rds:DescribeDBSnapshots", manual, func(p *snapshotPage) ([]dbSnapshot, string) {
		out := make([]dbSnapshot, len(p.Items))
		for i, v := range p.Items {
			out[i] = dbSnapshot{name: v.ID, arn: v.ARN, created: v.Created, encrypted: v.Encrypted}
		}
		return out, p.Next
	})
	s.fail("rds:DescribeDBSnapshots", "regions", region, own.err)
	ofClusters := list(ctx, s, region, "rds:DescribeDBClusterSnapshots", manual, func(p *clusterSnapshotPage) ([]dbSnapshot, string) {
		out := make([]dbSnapshot, len(p.Items))
		for i, v := range p.Items {
			out[i] = dbSnapshot{name: v.ID, arn: v.ARN, created: v.Created, encrypted: v.Encrypted}
		}
		return out, p.Next
	})
	s.fail("rds:DescribeDBClusterSnapshots", "regions", region, ofClusters.err)

	shares := func(ctx context.Context, v dbSnapshot, op, parameter string, attributes func([]byte) ([]rdsAttribute, error)) dbSnapshot {
		data, _, err := s.client.do(ctx, request{op: op, region: region, form: url.Values{parameter: {v.name}}})
		var found []rdsAttribute
		if err == nil {
			found, err = attributes(data)
		}
		if err != nil {
			s.fail(op, "snapshots", v.name, err)
			return v
		}
		public := false
		for _, a := range found {
			if a.Name != "restore" {
				continue
			}
			public = slices.Contains(a.Values, "all")
			v.others = slices.ContainsFunc(a.Values, func(x string) bool { return x != "all" && x != s.account })
		}
		v.public = &public
		return v
	}
	databaseSnapshots := gather(ctx, own.items, func(ctx context.Context, v dbSnapshot) dbSnapshot {
		return shares(ctx, v, "rds:DescribeDBSnapshotAttributes", "DBSnapshotIdentifier", func(data []byte) ([]rdsAttribute, error) {
			var out struct {
				Items []rdsAttribute `xml:"DescribeDBSnapshotAttributesResult>DBSnapshotAttributesResult>DBSnapshotAttributes>DBSnapshotAttribute"`
			}
			err := unmarshalXML(data, &out)
			return out.Items, err
		})
	})
	clusterSnapshots := gather(ctx, ofClusters.items, func(ctx context.Context, v dbSnapshot) dbSnapshot {
		return shares(ctx, v, "rds:DescribeDBClusterSnapshotAttributes", "DBClusterSnapshotIdentifier", func(data []byte) ([]rdsAttribute, error) {
			var out struct {
				Items []rdsAttribute `xml:"DescribeDBClusterSnapshotAttributesResult>DBClusterSnapshotAttributesResult>DBClusterSnapshotAttributes>DBClusterSnapshotAttribute"`
			}
			err := unmarshalXML(data, &out)
			return out.Items, err
		})
	})

	return func() {
		for _, db := range instances.items {
			s.addDatabase(region, db)
		}
		for _, c := range clusters.items {
			p := map[string]any{model.PropEngine: model.Short(c.Engine, 64)}
			setBool(p, model.PropEncrypted, c.Encrypted)
			setBool(p, model.PropDeletionProtection, c.Protected)
			setBool(p, model.PropAWSIAMAuth, c.IAMAuth)
			setBackup(p, c.Retention)
			setTime(p, model.PropCreatedAt, c.Created)
			id := s.node(model.NodeDatabase, c.ARN, c.ID, region, "AWS::RDS::DBCluster", p)
			if c.Encrypted != nil && *c.Encrypted {
				s.usesKey(id, region, c.Key)
			}
		}
		add := func(all []dbSnapshot, native string) {
			for _, v := range all {
				p := map[string]any{}
				setBool(p, model.PropEncrypted, v.encrypted)
				setTime(p, model.PropCreatedAt, v.created)
				if v.public != nil {
					p[model.PropPublic], p[model.PropSharedOutside] = *v.public, v.others
				}
				s.node(model.NodeSnapshot, v.arn, v.name, region, native, p)
			}
		}
		add(databaseSnapshots, "AWS::RDS::DBSnapshot")
		add(clusterSnapshots, "AWS::RDS::DBClusterSnapshot")
	}
}

func setBool(p map[string]any, property string, v *bool) {
	if v != nil {
		p[property] = *v
	}
}

func setBackup(p map[string]any, days *int) {
	if days != nil {
		p[model.PropBackupDays], p[model.PropBackup] = *days, *days > 0
	}
}

func (s *scan) addDatabase(region string, db dbInstance) {
	p := map[string]any{model.PropEngine: model.Short(db.Engine, 64)}
	setBool(p, model.PropEncrypted, db.Encrypted)
	setBool(p, model.PropAutoUpdate, db.AutoUpdate)
	// A member of a cluster takes these from the cluster.
	if db.Cluster == "" {
		setBool(p, model.PropDeletionProtection, db.Protected)
		setBool(p, model.PropAWSMultiZone, db.MultiAZ)
		setBool(p, model.PropAWSIAMAuth, db.IAMAuth)
		setBackup(p, db.Retention)
	}
	setTime(p, model.PropCreatedAt, db.Created)
	p[model.PropAWSClusterMember] = db.Cluster != ""
	var open []string
	if db.Public != nil {
		p[model.PropPublicEndpoint] = *db.Public
		n := s.nets[region]
		switch {
		case !*db.Public:
			p[model.PropExposed], p[model.PropOpenPorts], p[model.PropExposureReason] = false, []string{}, "it has no public address"
		case db.Port <= 0 || db.Port > 65535 || n == nil:
			p[model.PropExposureReason] = "its port or network is not known"
		default:
			only := portSet{tcp: []span{{db.Port, db.Port}}}
			open = exposure(p, n.reachable(endpoint{subnets: db.Subnets, groups: db.Groups, v4: true}, &only))
		}
	}
	id := s.node(model.NodeDatabase, db.ARN, db.ID, region, "AWS::RDS::DBInstance", p)
	if db.Encrypted != nil && *db.Encrypted {
		s.usesKey(id, region, db.Key)
	}
	if open != nil {
		s.expose(id, open)
	}
}

type tableFacts struct {
	name, arn string
	read      bool
	created   json.Number
	protected *bool
	sseKey    *string // nil: the key that AWS owns
	recovery  *bool
	policy    string
	unread    bool
}

func (s *scan) readDynamoDB(ctx context.Context, region string) apply {
	var names []string
	type listPage struct {
		TableNames             []string
		LastEvaluatedTableName string
	}
	err := jsonPages(ctx, s, region, "dynamodb:ListTables", "ExclusiveStartTableName", map[string]any{"Limit": 100}, func(p *listPage) string {
		names = append(names, p.TableNames...)
		return p.LastEvaluatedTableName
	})
	s.fail("dynamodb:ListTables", "regions", region, err)
	tables := gather(ctx, names, func(ctx context.Context, name string) tableFacts {
		f := tableFacts{name: name, arn: s.arn("dynamodb", region, "table/"+name)}
		var out struct {
			Table struct {
				TableArn                  string
				CreationDateTime          json.Number
				DeletionProtectionEnabled *bool
				SSEDescription            *struct{ KMSMasterKeyArn string }
			}
		}
		if err := s.client.json(ctx, request{op: "dynamodb:DescribeTable", region: region, body: map[string]any{"TableName": name}}, &out); err != nil {
			s.fail("dynamodb:DescribeTable", "tables", name, err)
			f.unread = true
			return f
		}
		t := out.Table
		if strings.HasPrefix(t.TableArn, "arn:") {
			f.arn = t.TableArn
		}
		f.read, f.created, f.protected = true, t.CreationDateTime, t.DeletionProtectionEnabled
		if t.SSEDescription != nil {
			f.sseKey = &t.SSEDescription.KMSMasterKeyArn
		}
		var backups struct {
			ContinuousBackupsDescription struct {
				PointInTimeRecoveryDescription struct{ PointInTimeRecoveryStatus string }
			}
		}
		if err := s.client.json(ctx, request{op: "dynamodb:DescribeContinuousBackups", region: region, body: map[string]any{"TableName": name}}, &backups); err != nil {
			s.fail("dynamodb:DescribeContinuousBackups", "tables", name, err)
		} else if status := backups.ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus; status != "" {
			on := status == "ENABLED"
			f.recovery = &on
		}
		var p struct{ Policy string }
		err := s.client.json(ctx, request{op: "dynamodb:GetResourcePolicy", region: region, body: map[string]any{"ResourceArn": f.arn}}, &p)
		if err != nil && fetch.CodeOf(err) != "PolicyNotFoundException" {
			s.fail("dynamodb:GetResourcePolicy", "tables", name, err)
			f.unread = true
		}
		f.policy = p.Policy
		return f
	})
	return func() {
		for _, t := range tables {
			if t.name == "" {
				continue
			}
			p := map[string]any{}
			if t.read {
				// Every table is encrypted.
				p[model.PropEncrypted] = true
			}
			setBool(p, model.PropDeletionProtection, t.protected)
			setBool(p, model.PropBackup, t.recovery)
			setEpoch(p, model.PropCreatedAt, t.created)
			id := s.node(model.NodeDatabase, t.arn, t.name, region, "AWS::DynamoDB::Table", p)
			resource := policy.Resource{Node: id, ARN: t.arn, Account: s.account, Type: model.NodeDatabase, Unread: t.unread}
			switch {
			case t.sseKey != nil:
				resource.KeyForData = s.usesKey(id, region, *t.sseKey)
			case t.read:
				s.b.Set(id, model.PropCustomerKey, false)
			}
			s.attach(resource, t.policy, "tables", t.name)
		}
	}
}
