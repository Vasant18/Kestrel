package aws

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

type loadBalancer struct {
	ARN       string   `xml:"LoadBalancerArn"`
	Name      string   `xml:"LoadBalancerName"`
	Scheme    string   `xml:"Scheme"`
	Type      string   `xml:"Type"`
	VPC       string   `xml:"VpcId"`
	Addresses string   `xml:"IpAddressType"`
	Created   string   `xml:"CreatedTime"`
	Groups    []string `xml:"SecurityGroups>member"`
	Subnets   []string `xml:"AvailabilityZones>member>SubnetId"`
}

type listener struct {
	Port     int    `xml:"Port"`
	Protocol string `xml:"Protocol"`
	Policy   string `xml:"SslPolicy"`
	Actions  []struct {
		Type     string `xml:"Type"`
		Redirect string `xml:"RedirectConfig>Protocol"`
	} `xml:"DefaultActions>member"`
}

type targetGroup struct {
	ARN       string   `xml:"TargetGroupArn"`
	Type      string   `xml:"TargetType"`
	Balancers []string `xml:"LoadBalancerArns>member"`
}

type target struct {
	ID    string `xml:"Target>Id"`
	State string `xml:"TargetHealth>State"`
}

type balancers struct {
	list      listed[loadBalancer]
	groups    listed[targetGroup]
	listeners map[string]listed[listener] // by load balancer
	targets   map[string]listed[target]   // by target group
}

// queryPages reads every page of a query list that uses Marker.
func queryPages(ctx context.Context, s *scan, region, op string, params url.Values, out func() any, take func(any) (marker string)) error {
	return pages(ctx, func(marker string) (string, error) {
		form := url.Values{}
		for k, v := range params {
			form[k] = v
		}
		if marker != "" {
			form.Set("Marker", marker)
		}
		page := out()
		if err := s.client.xml(ctx, request{op: op, region: region, form: form}, page); err != nil {
			return "", err
		}
		return take(page), nil
	})
}

// list reads one paged query list.
func list[T, P any](ctx context.Context, s *scan, region, op string, params url.Values, take func(*P) ([]T, string)) listed[T] {
	var out listed[T]
	out.err = queryPages(ctx, s, region, op, params, func() any { return new(P) }, func(page any) string {
		items, next := take(page.(*P))
		out.items = append(out.items, items...)
		return next
	})
	return out
}

func (s *scan) readBalancers(ctx context.Context, region string) balancers {
	type balancerPage struct {
		Items []loadBalancer `xml:"DescribeLoadBalancersResult>LoadBalancers>member"`
		Next  string         `xml:"DescribeLoadBalancersResult>NextMarker"`
	}
	type groupPage struct {
		Items []targetGroup `xml:"DescribeTargetGroupsResult>TargetGroups>member"`
		Next  string        `xml:"DescribeTargetGroupsResult>NextMarker"`
	}
	type listenerPage struct {
		Items []listener `xml:"DescribeListenersResult>Listeners>member"`
		Next  string     `xml:"DescribeListenersResult>NextMarker"`
	}
	b := balancers{listeners: map[string]listed[listener]{}, targets: map[string]listed[target]{}}
	b.list = list(ctx, s, region, "elasticloadbalancing:DescribeLoadBalancers", nil, func(p *balancerPage) ([]loadBalancer, string) { return p.Items, p.Next })
	s.fail("elasticloadbalancing:DescribeLoadBalancers", "regions", region, b.list.err)
	if len(b.list.items) == 0 {
		return b
	}
	listeners := gather(ctx, b.list.items, func(ctx context.Context, lb loadBalancer) listed[listener] {
		l := list(ctx, s, region, "elasticloadbalancing:DescribeListeners", url.Values{"LoadBalancerArn": {lb.ARN}},
			func(p *listenerPage) ([]listener, string) { return p.Items, p.Next })
		s.fail("elasticloadbalancing:DescribeListeners", "load balancers", lb.Name, l.err)
		return l
	})
	for i, lb := range b.list.items {
		b.listeners[lb.ARN] = listeners[i]
	}
	b.groups = list(ctx, s, region, "elasticloadbalancing:DescribeTargetGroups", nil, func(p *groupPage) ([]targetGroup, string) { return p.Items, p.Next })
	s.fail("elasticloadbalancing:DescribeTargetGroups", "regions", region, b.groups.err)
	targets := gather(ctx, b.groups.items, func(ctx context.Context, g targetGroup) listed[target] {
		var out struct {
			Items []target `xml:"DescribeTargetHealthResult>TargetHealthDescriptions>member"`
		}
		err := s.client.xml(ctx, request{op: "elasticloadbalancing:DescribeTargetHealth", region: region, form: url.Values{"TargetGroupArn": {g.ARN}}}, &out)
		s.fail("elasticloadbalancing:DescribeTargetHealth", "target groups", g.ARN, err)
		return listed[target]{out.Items, err}
	})
	for i, g := range b.groups.items {
		b.targets[g.ARN] = targets[i]
	}
	return b
}

var tlsVersion = regexp.MustCompile(`-(?:TLS13|TLS|FS)-1-([0-3])(?:-|$)`)

// oldPolicies are the policies that accept TLS 1.0 and do not say so in their
// name.
var oldPolicies = []string{"ELBSecurityPolicy-2015-05", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-FS-2018-06"}

// minTLS reads the oldest version a security policy accepts from its name.
func minTLS(policy string) (float64, bool) {
	if slices.Contains(oldPolicies, policy) {
		return 1.0, true
	}
	m := tlsVersion.FindStringSubmatch(policy)
	if m == nil {
		return 0, false
	}
	minor, _ := strconv.Atoi(m[1])
	return float64(10+minor) / 10, true
}

// listening returns the ports of the listeners, and what they say about TLS.
func listening(list []listener, p map[string]any) portSet {
	var open portSet
	plain, encrypted, other := 0, 0, 0
	oldest, unknown := 0.0, false
	for _, l := range list {
		if l.Port < 1 || l.Port > 65535 {
			continue
		}
		one := []span{{l.Port, l.Port}}
		protocol := strings.ToUpper(l.Protocol)
		switch protocol {
		case "UDP", "QUIC":
			open = open.union(portSet{udp: one})
		case "TCP_UDP", "TCP_QUIC":
			open = open.union(portSet{tcp: one, udp: one})
		default:
			open = open.union(portSet{tcp: one})
		}
		switch protocol {
		case "HTTPS", "TLS":
			encrypted++
			v, ok := minTLS(l.Policy)
			switch {
			case !ok:
				unknown = true
			case oldest == 0 || v < oldest:
				oldest = v
			}
		case "HTTP":
			redirects := slices.ContainsFunc(l.Actions, func(a struct {
				Type     string `xml:"Type"`
				Redirect string `xml:"RedirectConfig>Protocol"`
			}) bool {
				return a.Type == "redirect" && strings.EqualFold(a.Redirect, "HTTPS")
			})
			if !redirects {
				plain++
			}
		default:
			other++
		}
	}
	web := slices.ContainsFunc(list, func(l listener) bool {
		return strings.EqualFold(l.Protocol, "HTTP") || strings.EqualFold(l.Protocol, "HTTPS")
	})
	p[model.PropAWSWebListener], p[model.PropAWSTLSListener] = web, encrypted > 0
	switch {
	case plain > 0:
		p[model.PropTLSRequired] = false
	case other == 0 && len(list) > 0:
		p[model.PropTLSRequired] = true
	}
	// An older version that was seen counts even when another name is not known.
	if encrypted > 0 && oldest > 0 && (!unknown || oldest < 1.2) {
		p[model.PropMinTLS] = oldest
	}
	return open
}

func (s *scan) addBalancers(region string, b balancers, n *network, machines, byAddress map[string]string) {
	nodes := map[string]string{}
	for _, lb := range b.list.items {
		p := map[string]any{}
		facing, internal := lb.Scheme == "internet-facing", lb.Scheme == "internal"
		if facing || internal {
			p[model.PropAWSInternetFacing], p[model.PropPublicEndpoint] = facing, facing
		}
		setTime(p, model.PropCreatedAt, lb.Created)
		listeners := b.listeners[lb.ARN]
		var ways []string
		var open portSet
		if listeners.known() {
			open = listening(listeners.items, p)
		}
		switch {
		case internal:
			p[model.PropExposed], p[model.PropOpenPorts], p[model.PropExposureReason] = false, []string{}, "the load balancer is internal"
		case !facing:
			p[model.PropExposureReason] = "its scheme is not known"
		case !listeners.known():
			p[model.PropExposureReason] = "the listeners could not be read"
		default:
			e := endpoint{subnets: lb.Subnets, groups: lb.Groups,
				v4: lb.Addresses != "dualstack-without-public-ipv4", v6: strings.HasPrefix(lb.Addresses, "dualstack"),
				unfiltered: len(lb.Groups) == 0 && lb.Type == "network"}
			ways = exposure(p, n.reachable(e, &open))
		}
		id := s.node(model.NodeLoadBalancer, lb.ARN, lb.Name, region, "AWS::ElasticLoadBalancingV2::LoadBalancer", p)
		nodes[lb.ARN] = id
		if ways != nil {
			s.expose(id, ways)
		}
	}
	// A target group can send to machines, to addresses, to a function or to
	// another load balancer. Containers register addresses; the service that
	// runs them is linked when it is read.
	routed := map[[2]string]bool{}
	for _, g := range b.groups.items {
		for _, lbARN := range g.Balancers {
			from, ok := nodes[lbARN]
			if !ok {
				continue
			}
			s.targetGroups[g.ARN] = append(s.targetGroups[g.ARN], from)
			for _, t := range b.targets[g.ARN].items {
				if t.State == "draining" {
					continue
				}
				var to string
				switch g.Type {
				case "instance":
					if to = machines[t.ID]; to == "" && instanceID.MatchString(t.ID) {
						to = s.stub(model.NodeMachine, s.arn("ec2", region, "instance/"+t.ID))
					}
				case "ip":
					vpc := ""
					for _, lb := range b.list.items {
						if lb.ARN == lbARN {
							vpc = lb.VPC
						}
					}
					to = byAddress[vpc+" "+t.ID]
				case "lambda":
					if strings.HasPrefix(t.ID, "arn:") {
						to = s.stub(model.NodeFunction, t.ID)
					}
				case "alb":
					if strings.HasPrefix(t.ID, "arn:") {
						to = s.stub(model.NodeLoadBalancer, t.ID)
					}
				}
				s.route(routed, from, to)
			}
		}
	}
}

func (s *scan) route(done map[[2]string]bool, from, to string) {
	if to == "" || done[[2]string{from, to}] {
		return
	}
	done[[2]string{from, to}] = true
	s.b.Link(from, model.EdgeRoutesTo, to, nil)
}
