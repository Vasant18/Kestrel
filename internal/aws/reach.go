package aws

import (
	"cmp"
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
)

const (
	anyV4 = "0.0.0.0/0"
	anyV6 = "::/0"
)

type ipPermission struct {
	Protocol string   `xml:"ipProtocol"`
	From     *int     `xml:"fromPort"`
	To       *int     `xml:"toPort"`
	V4       []string `xml:"ipRanges>item>cidrIp"`
	V6       []string `xml:"ipv6Ranges>item>cidrIpv6"`
	Groups   []string `xml:"groups>item>groupId"`
	Lists    []string `xml:"prefixListIds>item>prefixListId"`
}

type securityGroup struct {
	ID      string         `xml:"groupId"`
	Name    string         `xml:"groupName"`
	VPC     string         `xml:"vpcId"`
	Ingress []ipPermission `xml:"ipPermissions>item"`
	Egress  []ipPermission `xml:"ipPermissionsEgress>item"`
	Tags    []tag          `xml:"tagSet>item"`
}

// blocks are the address ranges of one family that the group lets in, each with
// its ports. Rules that name a group or a prefix list give none.
func (g securityGroup) blocks(family string) []block {
	var out []block
	for _, p := range g.Ingress {
		ranges := p.V4
		if family == anyV6 {
			ranges = p.V6
		}
		if len(ranges) == 0 {
			continue
		}
		named := ports(p.Protocol, p.From, p.To)
		for _, cidr := range ranges {
			out = append(out, blockOf(cidr, named))
		}
	}
	return out
}

// open is what the group lets every address of one family reach.
func (g securityGroup) open(family string) portSet { return openToEvery(family, g.blocks(family)) }

type aclEntry struct {
	Number   int    `xml:"ruleNumber"`
	Protocol string `xml:"protocol"`
	Action   string `xml:"ruleAction"`
	Egress   bool   `xml:"egress"`
	V4       string `xml:"cidrBlock"`
	V6       string `xml:"ipv6CidrBlock"`
	From     *int   `xml:"portRange>from"`
	To       *int   `xml:"portRange>to"`
}

type networkACL struct {
	ID      string     `xml:"networkAclId"`
	VPC     string     `xml:"vpcId"`
	Default bool       `xml:"default"`
	Entries []aclEntry `xml:"entrySet>item"`
	Subnets []string   `xml:"associationSet>item>subnetId"`
	Tags    []tag      `xml:"tagSet>item"`
}

// maxACLRules is well above the 40 rules AWS allows in one direction.
const maxACLRules = 200

// allowed is what the list lets through in one direction for every address. The
// rules are taken in order. A port is decided at the rule with which the ranges
// allowed, or the ranges denied, come to cover every address; a rule for a few
// addresses does not decide it alone.
func (a networkACL) allowed(egress bool, family string) portSet {
	entries := slices.Clone(a.Entries)
	slices.SortStableFunc(entries, func(x, y aclEntry) int { return cmp.Compare(x.Number, y.Number) })
	var out portSet
	var allows, denies []block
	left := everyPort // not decided yet
	for _, e := range entries {
		cidr := e.V4
		if family == anyV6 {
			cidr = e.V6
		}
		if e.Egress != egress || cidr == "" || len(allows)+len(denies) >= maxACLRules {
			continue
		}
		b := blockOf(cidr, ports(e.Protocol, e.From, e.To))
		if e.Action == "allow" {
			allows = append(allows, b)
			decided := openToEvery(family, allows).intersect(left)
			out, left = out.union(decided), left.minus(decided)
		} else {
			denies = append(denies, b)
			left = left.minus(openToEvery(family, denies).intersect(left))
		}
	}
	return out
}

// through keeps the ports of a set that can also be answered: a network ACL has
// no memory, so it has to let the answer out again.
func (a networkACL) through(open portSet, family string) portSet {
	out := open.intersect(a.allowed(false, family))
	back := a.allowed(true, family).intersect(portSet{tcp: []span{{1024, 65535}}, udp: []span{{1024, 65535}}})
	if len(back.tcp) == 0 {
		out.tcp = nil
	}
	if len(back.udp) == 0 {
		out.udp = nil
	}
	return out
}

type subnet struct {
	ID       string   `xml:"subnetId"`
	VPC      string   `xml:"vpcId"`
	CIDR     string   `xml:"cidrBlock"`
	V6       []string `xml:"ipv6CidrBlockAssociationSet>item>ipv6CidrBlock"`
	PublicIP *bool    `xml:"mapPublicIpOnLaunch"`
	Tags     []tag    `xml:"tagSet>item"`
}

type routeTable struct {
	ID           string `xml:"routeTableId"`
	VPC          string `xml:"vpcId"`
	Associations []struct {
		Main   bool   `xml:"main"`
		Subnet string `xml:"subnetId"`
	} `xml:"associationSet>item"`
	Routes []struct {
		V4      string `xml:"destinationCidrBlock"`
		V6      string `xml:"destinationIpv6CidrBlock"`
		Gateway string `xml:"gatewayId"`
		State   string `xml:"state"`
	} `xml:"routeSet>item"`
}

type vpc struct {
	ID      string `xml:"vpcId"`
	Default bool   `xml:"isDefault"`
	CIDR    string `xml:"cidrBlock"`
	Tags    []tag  `xml:"tagSet>item"`
}

type internetGateway struct {
	ID   string   `xml:"internetGatewayId"`
	VPCs []string `xml:"attachmentSet>item>vpcId"`
}

type flowLog struct {
	Resource string `xml:"resourceId"`
	Status   string `xml:"flowLogStatus"`
}

// listed is a list and whether all of it was read. Without all of it, a missing
// entry means nothing.
type listed[T any] struct {
	items []T
	err   error
}

func (l listed[T]) known() bool { return l.err == nil }

// describe reads every page of an ec2 list.
func describe[T any](ctx context.Context, s *scan, region, op string, params url.Values, max int, page func([]byte) ([]T, string, error)) listed[T] {
	var out listed[T]
	out.err = pages(ctx, func(token string) (string, error) {
		form := url.Values{}
		for k, v := range params {
			form[k] = v
		}
		if max > 0 {
			form.Set("MaxResults", strconv.Itoa(max))
		}
		if token != "" {
			form.Set("NextToken", token)
		}
		data, _, err := s.client.do(ctx, request{op: op, region: region, form: form})
		if err != nil {
			return "", err
		}
		items, next, err := page(data)
		out.items = append(out.items, items...)
		return next, err
	})
	s.fail(op, "regions", region, out.err)
	return out
}

// ec2Page reads one page of an ec2 answer whose list is in an element named set.
func ec2Page[T any](set string) func([]byte) ([]T, string, error) {
	return func(data []byte) ([]T, string, error) { return readSet[T](data, set) }
}

// network is what decides which ports of an address can be reached in a region.
type network struct {
	groups  map[string]securityGroup
	subnets map[string]subnet
	acls    map[string]networkACL // by subnet
	routes  []routeTable

	groupsKnown, subnetsKnown, aclsKnown, routesKnown bool
}

// defaultGroup is the default security group of the VPC of the subnets, or
// nothing when it was not read.
func (n *network) defaultGroup(subnets []string) []string {
	for _, id := range subnets {
		for _, g := range n.groups {
			if sub, ok := n.subnets[id]; ok && g.Name == "default" && g.VPC == sub.VPC {
				return []string{g.ID}
			}
		}
	}
	return nil
}

// mayHaveV6 tells whether an interface in one of the subnets can have an IPv6
// address. A subnet that was not read may give one.
func (n *network) mayHaveV6(subnets []string) bool {
	return slices.ContainsFunc(subnets, func(id string) bool {
		sub, ok := n.subnets[id]
		return !ok || !n.subnetsKnown || len(sub.V6) > 0
	})
}

// routed tells whether a subnet sends traffic for any address to an internet
// gateway.
func (n *network) routed(subnetID, family string) (yes, known bool) {
	sub, ok := n.subnets[subnetID]
	if !n.routesKnown || !ok {
		return false, false
	}
	var table, main *routeTable
	for i := range n.routes {
		t := &n.routes[i]
		for _, a := range t.Associations {
			if a.Subnet == subnetID {
				table = t
			}
			if a.Main && t.VPC == sub.VPC {
				main = t
			}
		}
	}
	if table == nil {
		table = main
	}
	if table == nil {
		return false, false
	}
	for _, r := range table.Routes {
		destination := r.V4
		if family == anyV6 {
			destination = r.V6
		}
		if destination == family && len(r.Gateway) > 4 && r.Gateway[:4] == "igw-" && r.State != "blackhole" {
			return true, true
		}
	}
	return false, true
}

// endpoint is one network interface with an address on the internet, or one that
// could have it.
type endpoint struct {
	subnets []string
	groups  []string
	v4, v6  bool // it has a public address of the family
	// unfiltered: it has no security group at all, as a network load balancer may.
	unfiltered bool
}

// reach is what can be reached from any address.
type reach struct {
	ports   portSet
	known   bool
	partial bool // something could not be read, so more may be open
	reason  string
}

func (r reach) exposed() bool { return !r.ports.empty() }

// reachable follows the whole way in: a public address, a security group, a route
// to an internet gateway and the network ACL of the subnet. filter, when set,
// limits the ports to those that something listens on. An answer of no needs only
// one closed step; an answer of yes needs all of them.
func (n *network) reachable(e endpoint, filter *portSet) reach {
	if !e.v4 && !e.v6 {
		return reach{known: true, reason: "it has no public address"}
	}
	out := reach{known: true, reason: "it has no public address"}
	var unsure string
	unread := false // a group of the address was not read
	for _, family := range []string{anyV4, anyV6} {
		if family == anyV4 && !e.v4 || family == anyV6 && !e.v6 {
			continue
		}
		open, missing := everyPort, false
		if !e.unfiltered {
			missing = !n.groupsKnown || len(e.groups) == 0
			// Ranges of several groups add up.
			var blocks []block
			for _, id := range e.groups {
				g, ok := n.groups[id]
				missing = missing || !ok
				blocks = append(blocks, g.blocks(family)...)
			}
			open = openToEvery(family, blocks)
		}
		unread = unread || missing
		if filter != nil {
			open = open.intersect(*filter)
		}
		if open.empty() {
			// The port that is asked about may be open in a group that was not
			// read.
			if missing {
				unsure = "the security groups could not all be read"
			} else {
				out.reason = "no security group lets any address in over TCP or UDP"
			}
			continue
		}
		// Any one subnet of the interface is enough; a load balancer has several.
		for _, id := range e.subnets {
			routed, known := n.routed(id, family)
			if !known {
				unsure = "the route to the internet could not be read"
				continue
			}
			if !routed {
				out.reason = "the subnet has no route to an internet gateway"
				continue
			}
			acl, ok := n.acls[id]
			if !n.aclsKnown || !ok {
				unsure = "the network ACL could not be read"
				continue
			}
			through := acl.through(open, family)
			if through.empty() {
				out.reason = "the network ACL does not let it through"
				continue
			}
			out.ports = out.ports.union(through)
		}
		if len(e.subnets) == 0 {
			unsure = "the subnet is not known"
		}
	}
	switch {
	case out.exposed():
		out.partial = unread || unsure != ""
		out.reason = "public address, a security group and network ACL that let any address in, and a route to an internet gateway"
	case unsure != "":
		out.known, out.reason = false, unsure
	}
	return out
}

// publicAddress tells whether an address is one the internet can send to.
func publicAddress(text string) bool {
	a, err := netip.ParseAddr(text)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate()
}
