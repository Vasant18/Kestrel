package aws

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	// maxSnapshotChecks bounds the one request a snapshot needs to find out
	// whether it is public.
	maxSnapshotChecks = 2000
	maxCIDRs          = 100
)

var (
	instanceID = regexp.MustCompile(`^i-[0-9a-f]{8,32}$`)
	snapshotID = regexp.MustCompile(`^snap-[0-9a-f]{8,32}$`)
	imageID    = regexp.MustCompile(`^ami-[0-9a-f]{8,32}$`)
)

// readSet reads the items of the named list of an ec2 answer and the token of the
// next page.
func readSet[T any](data []byte, set string) (items []T, next string, err error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			return items, next, nil
		}
		if err != nil {
			return nil, "", errUnreadable
		}
		switch t := token.(type) {
		case xml.EndElement:
			depth--
		case xml.StartElement:
			depth++
			if depth != 2 {
				continue
			}
			switch t.Name.Local {
			case set:
				var list struct {
					Items []T `xml:"item"`
				}
				if d.DecodeElement(&list, &t) != nil {
					return nil, "", errUnreadable
				}
				items = list.Items
				depth--
			case "nextToken":
				if d.DecodeElement(&next, &t) != nil {
					return nil, "", errUnreadable
				}
				depth--
			}
		}
	}
}

type volume struct {
	ID        string `xml:"volumeId"`
	Encrypted *bool  `xml:"encrypted"`
	Key       string `xml:"kmsKeyId"`
	Status    string `xml:"status"`
	Created   string `xml:"createTime"`
	Attached  []struct {
		Instance string `xml:"instanceId"`
	} `xml:"attachmentSet>item"`
	Tags []tag `xml:"tagSet>item"`
}

type snapshot struct {
	ID        string `xml:"snapshotId"`
	Volume    string `xml:"volumeId"`
	Owner     string `xml:"ownerId"`
	Encrypted *bool  `xml:"encrypted"`
	Key       string `xml:"kmsKeyId"`
	Started   string `xml:"startTime"`
	Status    string `xml:"status"`
	Tags      []tag  `xml:"tagSet>item"`
}

type image struct {
	Owner   string `xml:"imageOwnerId"`
	ID      string `xml:"imageId"`
	Name    string `xml:"name"`
	Public  *bool  `xml:"isPublic"`
	Created string `xml:"creationDate"`
	Tags    []tag  `xml:"tagSet>item"`
}

type shared struct {
	public, others, known bool
}

// computed is everything ec2 and the load balancers of a region say.
type computed struct {
	instances listed[reservation]
	groups    listed[securityGroup]
	acls      listed[networkACL]
	subnets   listed[subnet]
	routes    listed[routeTable]
	gateways  listed[internetGateway]
	vpcs      listed[vpc]
	flowLogs  listed[flowLog]
	volumes   listed[volume]
	snapshots listed[snapshot]
	images    listed[image]
	sharing   map[string]shared

	ebsDefault, ebsKnown bool
	balancers            balancers
}

// readNetwork reads machines, what surrounds them, and the load balancers.
func (s *scan) readNetwork(ctx context.Context, region string) apply {
	var c computed
	self := url.Values{"Owner.1": {"self"}}
	reads := []func(){
		func() {
			c.instances = describe(ctx, s, region, "ec2:DescribeInstances", nil, 1000, ec2Page[reservation]("reservationSet"))
		},
		func() {
			c.groups = describe(ctx, s, region, "ec2:DescribeSecurityGroups", nil, 1000, ec2Page[securityGroup]("securityGroupInfo"))
		},
		func() {
			c.acls = describe(ctx, s, region, "ec2:DescribeNetworkAcls", nil, 1000, ec2Page[networkACL]("networkAclSet"))
		},
		func() {
			c.subnets = describe(ctx, s, region, "ec2:DescribeSubnets", nil, 1000, ec2Page[subnet]("subnetSet"))
		},
		func() {
			c.routes = describe(ctx, s, region, "ec2:DescribeRouteTables", nil, 100, ec2Page[routeTable]("routeTableSet"))
		},
		func() {
			c.gateways = describe(ctx, s, region, "ec2:DescribeInternetGateways", nil, 1000, ec2Page[internetGateway]("internetGatewaySet"))
		},
		func() { c.vpcs = describe(ctx, s, region, "ec2:DescribeVpcs", nil, 1000, ec2Page[vpc]("vpcSet")) },
		func() {
			c.flowLogs = describe(ctx, s, region, "ec2:DescribeFlowLogs", nil, 1000, ec2Page[flowLog]("flowLogSet"))
		},
		func() {
			c.volumes = describe(ctx, s, region, "ec2:DescribeVolumes", nil, 500, ec2Page[volume]("volumeSet"))
		},
		func() {
			c.snapshots = describe(ctx, s, region, "ec2:DescribeSnapshots", self, 1000, ec2Page[snapshot]("snapshotSet"))
			// Only what the account owns is its resource, whatever the list holds.
			c.snapshots.items = slices.DeleteFunc(c.snapshots.items, func(v snapshot) bool { return v.Owner != "" && v.Owner != s.account })
			c.sharing = s.snapshotSharing(ctx, region, c.snapshots.items)
		},
		func() {
			c.images = describe(ctx, s, region, "ec2:DescribeImages", self, 1000, ec2Page[image]("imagesSet"))
			c.images.items = slices.DeleteFunc(c.images.items, func(v image) bool { return v.Owner != "" && v.Owner != s.account })
		},
		func() {
			var out struct {
				Enabled *bool `xml:"ebsEncryptionByDefault"`
			}
			if err := s.client.xml(ctx, request{op: "ec2:GetEbsEncryptionByDefault", region: region}, &out); err != nil {
				s.fail("ec2:GetEbsEncryptionByDefault", "regions", region, err)
			} else if out.Enabled != nil {
				c.ebsDefault, c.ebsKnown = *out.Enabled, true
			}
		},
		func() { c.balancers = s.readBalancers(ctx, region) },
	}
	gather(ctx, reads, func(_ context.Context, read func()) struct{} { read(); return struct{}{} })
	return func() { s.addNetwork(region, &c) }
}

func (s *scan) snapshotSharing(ctx context.Context, region string, all []snapshot) map[string]shared {
	var ids []string
	for _, snap := range all {
		if snapshotID.MatchString(snap.ID) {
			ids = append(ids, snap.ID)
		}
	}
	if len(ids) > maxSnapshotChecks {
		s.gaps.Say("%s has %d snapshots; whether they are public was read for %d", region, len(ids), maxSnapshotChecks)
		ids = ids[:maxSnapshotChecks]
	}
	answers := gather(ctx, ids, func(ctx context.Context, id string) shared {
		var out struct {
			Permissions []struct {
				Group string `xml:"group"`
				User  string `xml:"userId"`
			} `xml:"createVolumePermission>item"`
		}
		form := url.Values{"SnapshotId": {id}, "Attribute": {"createVolumePermission"}}
		if err := s.client.xml(ctx, request{op: "ec2:DescribeSnapshotAttribute", region: region, form: form}, &out); err != nil {
			s.fail("ec2:DescribeSnapshotAttribute", "snapshots", id, err)
			return shared{}
		}
		answer := shared{known: true}
		for _, p := range out.Permissions {
			answer.public = answer.public || p.Group == "all"
			answer.others = answer.others || p.User != "" && p.User != s.account
		}
		return answer
	})
	out := make(map[string]shared, len(ids))
	for i, id := range ids {
		out[id] = answers[i]
	}
	return out
}

func byID[T any](list []T, id func(T) string) map[string]T {
	out := make(map[string]T, len(list))
	for _, v := range list {
		out[id(v)] = v
	}
	return out
}

// networkOf indexes what decides reachability in a region.
func networkOf(c *computed) *network {
	n := &network{
		groups:  byID(c.groups.items, func(g securityGroup) string { return g.ID }),
		subnets: byID(c.subnets.items, func(v subnet) string { return v.ID }),
		acls:    map[string]networkACL{}, routes: c.routes.items,
		groupsKnown: c.groups.known(), subnetsKnown: c.subnets.known(), aclsKnown: c.acls.known(), routesKnown: c.routes.known(),
	}
	for _, acl := range c.acls.items {
		for _, id := range acl.Subnets {
			n.acls[id] = acl
		}
	}
	return n
}

func (s *scan) addNetwork(region string, c *computed) {
	n := networkOf(c)
	s.nets[region] = n
	s.ebsDefault.add(region, c.ebsDefault, c.ebsKnown)
	s.addVPCs(region, c)
	s.addFirewalls(region, c)

	for _, v := range c.volumes.items {
		p := map[string]any{model.PropAWSAttached: len(v.Attached) > 0, model.PropStatus: strings.ToLower(v.Status)}
		if v.Encrypted != nil {
			p[model.PropEncrypted] = *v.Encrypted
		}
		setTime(p, model.PropCreatedAt, v.Created)
		if tags := tagList(v.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		id := s.node(model.NodeDisk, s.arn("ec2", region, "volume/"+v.ID), nameTag(v.Tags, v.ID), region, "AWS::EC2::Volume", p)
		if v.Encrypted != nil && *v.Encrypted {
			s.usesKey(id, region, v.Key)
		}
	}
	for _, snap := range c.snapshots.items {
		p := map[string]any{model.PropStatus: strings.ToLower(snap.Status)}
		if snap.Encrypted != nil {
			p[model.PropEncrypted] = *snap.Encrypted
		}
		if sharing := c.sharing[snap.ID]; sharing.known {
			p[model.PropPublic], p[model.PropSharedOutside] = sharing.public, sharing.others
		}
		setTime(p, model.PropCreatedAt, snap.Started)
		if tags := tagList(snap.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		id := s.node(model.NodeSnapshot, s.arn("ec2", region, "snapshot/"+snap.ID), nameTag(snap.Tags, snap.ID), region, "AWS::EC2::Snapshot", p)
		if snap.Encrypted != nil && *snap.Encrypted {
			s.usesKey(id, region, snap.Key)
		}
	}
	for _, img := range c.images.items {
		p := map[string]any{}
		if img.Public != nil {
			p[model.PropPublic] = *img.Public
		}
		setTime(p, model.PropCreatedAt, img.Created)
		if tags := tagList(img.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		s.node(model.NodeSnapshot, s.arn("ec2", region, "image/"+img.ID), firstOf(img.Name, img.ID), region, "AWS::EC2::Image", p)
	}

	machines, byAddress := s.addInstances(region, c, n)
	s.addBalancers(region, c.balancers, n, machines, byAddress)
}

func (s *scan) addVPCs(region string, c *computed) {
	logged := map[string]bool{}
	for _, f := range c.flowLogs.items {
		if strings.EqualFold(f.Status, "ACTIVE") {
			logged[f.Resource] = true
		}
	}
	gateway := map[string]bool{}
	for _, g := range c.gateways.items {
		for _, v := range g.VPCs {
			gateway[v] = true
		}
	}
	for _, v := range c.vpcs.items {
		p := map[string]any{model.PropAWSDefault: v.Default}
		if c.flowLogs.known() {
			// Logs of the network itself, or of every one of its subnets.
			all, count := true, 0
			for _, sub := range c.subnets.items {
				if sub.VPC == v.ID {
					count++
					all = all && logged[sub.ID]
				}
			}
			switch {
			case logged[v.ID]:
				p[model.PropFlowLogs] = true
			case c.subnets.known():
				p[model.PropFlowLogs] = count > 0 && all
			}
		}
		if tags := tagList(v.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		s.node(model.NodeNetwork, s.arn("ec2", region, "vpc/"+v.ID), nameTag(v.Tags, v.ID), region, "AWS::EC2::VPC", p)
	}
	for _, sub := range c.subnets.items {
		p := map[string]any{}
		if sub.PublicIP != nil {
			p[model.PropAWSAutoPublicIP] = *sub.PublicIP
		}
		if tags := tagList(sub.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		s.node(model.NodeNetwork, s.arn("ec2", region, "subnet/"+sub.ID), nameTag(sub.Tags, sub.ID), region, "AWS::EC2::Subnet", p)
	}
}

func (s *scan) addFirewalls(region string, c *computed) {
	for _, g := range c.groups.items {
		var cidrs []string
		for _, rule := range g.Ingress {
			cidrs = append(cidrs, rule.V4...)
			cidrs = append(cidrs, rule.V6...)
		}
		slices.Sort(cidrs)
		cidrs = slices.Compact(cidrs)
		if len(cidrs) > maxCIDRs {
			cidrs = cidrs[:maxCIDRs]
		}
		for i := range cidrs {
			cidrs[i] = model.Short(cidrs[i], 64)
		}
		v4, v6 := g.open(anyV4), g.open(anyV6)
		p := map[string]any{
			model.PropAWSDefault:      g.Name == "default",
			model.PropAWSHasRules:     len(g.Ingress)+len(g.Egress) > 0,
			model.PropAWSIngressPorts: v4.union(v6).list(),
			model.PropAWSIngressV4:    v4.list(),
			model.PropAWSIngressV6:    v6.list(),
		}
		if cidrs != nil {
			p[model.PropAllowedCIDRs] = cidrs
		}
		if tags := tagList(g.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		s.node(model.NodeFirewall, s.arn("ec2", region, "security-group/"+g.ID), firstOf(g.Name, g.ID), region, "AWS::EC2::SecurityGroup", p)
	}
	for _, acl := range c.acls.items {
		v4, v6 := acl.allowed(false, anyV4), acl.allowed(false, anyV6)
		p := map[string]any{model.PropAWSDefault: acl.Default, model.PropAWSIngressPorts: v4.union(v6).list(),
			model.PropAWSIngressV4: v4.list(), model.PropAWSIngressV6: v6.list()}
		if tags := tagList(acl.Tags); tags != nil {
			p[model.PropTags] = tags
		}
		s.node(model.NodeFirewall, s.arn("ec2", region, "network-acl/"+acl.ID), nameTag(acl.Tags, acl.ID), region, "AWS::EC2::NetworkAcl", p)
	}
}
