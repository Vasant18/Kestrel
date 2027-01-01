package aws

import (
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

type instanceInterface struct {
	Index     int      `xml:"attachment>deviceIndex"`
	Subnet    string   `xml:"subnetId"`
	Groups    []string `xml:"groupSet>item>groupId"`
	PublicIP  string   `xml:"association>publicIp"`
	V6        []string `xml:"ipv6AddressesSet>item>ipv6Address"`
	Addresses []struct {
		Private string `xml:"privateIpAddress"`
		Public  string `xml:"association>publicIp"`
	} `xml:"privateIpAddressesSet>item"`
}

// publicIPs are the public IPv4 addresses of the interface: an address can be
// tied to any of its private addresses.
func (nic instanceInterface) publicIPs() []string {
	var out []string
	if publicAddress(nic.PublicIP) {
		out = append(out, nic.PublicIP)
	}
	for _, a := range nic.Addresses {
		if publicAddress(a.Public) {
			out = append(out, a.Public)
		}
	}
	return out
}

type instance struct {
	ID         string   `xml:"instanceId"`
	Image      string   `xml:"imageId"`
	State      string   `xml:"instanceState>name"`
	Launched   string   `xml:"launchTime"`
	PrivateIP  string   `xml:"privateIpAddress"`
	PublicIP   string   `xml:"ipAddress"`
	V6         string   `xml:"ipv6Address"`
	VPC        string   `xml:"vpcId"`
	Subnet     string   `xml:"subnetId"`
	Groups     []string `xml:"groupSet>item>groupId"`
	Profile    string   `xml:"iamInstanceProfile>arn"`
	Tokens     string   `xml:"metadataOptions>httpTokens"`
	Metadata   string   `xml:"metadataOptions>httpEndpoint"`
	Hops       int      `xml:"metadataOptions>httpPutResponseHopLimit"`
	RootDevice string   `xml:"rootDeviceName"`
	Disks      []struct {
		Device string `xml:"deviceName"`
		Volume string `xml:"ebs>volumeId"`
	} `xml:"blockDeviceMapping>item"`
	Interfaces []instanceInterface `xml:"networkInterfaceSet>item"`
	Tags       []tag               `xml:"tagSet>item"`
}

type reservation struct {
	Instances []instance `xml:"instancesSet>item"`
}

// endpoints returns the ways into an instance.
func (i instance) endpoints() []endpoint {
	var out []endpoint
	primary, hasV4 := 0, false
	for _, nic := range i.Interfaces {
		e := endpoint{subnets: []string{nic.Subnet}, groups: nic.Groups, v4: len(nic.publicIPs()) > 0, v6: slices.ContainsFunc(nic.V6, publicAddress)}
		hasV4 = hasV4 || e.v4
		if nic.Index == 0 {
			primary = len(out)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return []endpoint{{subnets: []string{i.Subnet}, groups: i.Groups, v4: publicAddress(i.PublicIP), v6: publicAddress(i.V6)}}
	}
	if !hasV4 && publicAddress(i.PublicIP) {
		out[primary].v4 = true
	}
	return out
}

// reachableAll adds up what each way in lets through.
func reachableAll(n *network, list []endpoint, filter *portSet) reach {
	out := reach{known: true, reason: "it has no public address"}
	var unsure string
	for _, e := range list {
		r := n.reachable(e, filter)
		out.partial = out.partial || r.partial || !r.known
		switch {
		case r.exposed():
			out.ports, out.reason = out.ports.union(r.ports), r.reason
		case !r.known:
			unsure = r.reason
		case !out.exposed() && (e.v4 || e.v6):
			out.reason = r.reason
		}
	}
	if !out.exposed() {
		out.partial = false
		if unsure != "" {
			out.known, out.reason = false, unsure
		}
	}
	return out
}

// exposure records what a chain of network settings lets in, and returns the
// ports that are known to be open. When a part of the chain could not be read,
// the list of open ports is left out: there may be more.
func exposure(p map[string]any, r reach) []string {
	p[model.PropExposureReason] = r.reason
	switch {
	case r.exposed():
		p[model.PropExposed] = true
		if !r.partial {
			p[model.PropOpenPorts] = r.ports.list()
		}
		return r.ports.list()
	case r.known:
		p[model.PropExposed], p[model.PropOpenPorts] = false, []string{}
	}
	return nil
}

// addInstances adds the machines and returns their nodes by instance id and by
// VPC and private address.
func (s *scan) addInstances(region string, c *computed, n *network) (machines, byAddress map[string]string) {
	machines, byAddress = map[string]string{}, map[string]string{}
	// The newest completed copy of each volume, and the images of the account.
	newest := map[string]snapshot{}
	for _, snap := range c.snapshots.items {
		if snap.Status != "completed" || !snapshotID.MatchString(snap.ID) || snap.Volume == "" {
			continue
		}
		if have, ok := newest[snap.Volume]; !ok || stamp(snap.Started) > stamp(have.Started) {
			newest[snap.Volume] = snap
		}
	}
	images := byID(c.images.items, func(v image) string { return v.ID })
	for _, r := range c.instances.items {
		for _, i := range r.Instances {
			if !instanceID.MatchString(i.ID) || i.State == "terminated" {
				continue
			}
			arn := s.arn("ec2", region, "instance/"+i.ID)
			running := i.State == "running"
			p := map[string]any{
				model.PropInstanceID: "aws:" + i.ID, model.PropRunning: running, model.PropStatus: strings.ToLower(i.State),
				model.PropPublicEndpoint: slices.ContainsFunc(i.endpoints(), func(e endpoint) bool { return e.v4 || e.v6 }),
			}
			setTime(p, model.PropCreatedAt, i.Launched)
			public := i.PublicIP
			private := []string{i.PrivateIP}
			for _, nic := range i.Interfaces {
				if found := nic.publicIPs(); public == "" && len(found) > 0 {
					public = found[0]
				}
				for _, a := range nic.Addresses {
					private = append(private, a.Private)
				}
			}
			if public != "" {
				p[model.PropPublicIP] = model.Short(public, 64)
			}
			if i.PrivateIP != "" {
				p[model.PropPrivateIP] = model.Short(i.PrivateIP, 64)
			}
			if tags := tagList(i.Tags); tags != nil {
				p[model.PropTags] = tags
			}
			if i.Metadata != "" {
				on := i.Metadata != "disabled"
				p[model.PropAWSIMDSv2] = !on || i.Tokens == "required"
				// A container is one network hop further away than the machine.
				p[model.PropMetadataReachable] = on && (i.Tokens != "required" || i.Hops >= 2)
			}
			var open []string
			if running || i.State == "pending" {
				open = exposure(p, reachableAll(n, i.endpoints(), nil))
			} else {
				p[model.PropExposed], p[model.PropExposureReason] = false, "the instance is not running"
			}
			for _, d := range i.Disks {
				if d.Device != i.RootDevice && len(i.Disks) > 1 {
					continue
				}
				if snap, ok := newest[d.Volume]; ok {
					p[model.PropScanTarget] = "ebs:" + snap.ID
					setTime(p, model.PropScanTargetAt, snap.Started)
				}
			}
			if img, ok := images[i.Image]; ok && p[model.PropScanTarget] == nil && imageID.MatchString(img.ID) {
				p[model.PropScanTarget] = "ami:" + img.ID
				setTime(p, model.PropScanTargetAt, img.Created)
			}
			id := s.node(model.NodeMachine, arn, nameTag(i.Tags, i.ID), region, "AWS::EC2::Instance", p)
			machines[i.ID] = id
			for _, address := range private {
				if address != "" {
					byAddress[i.VPC+" "+address] = id
				}
			}
			if open != nil {
				s.expose(id, open)
			}
			if role, ok := s.profiles[i.Profile]; ok {
				s.runsAs(id, role)
			} else if i.Profile != "" {
				s.gaps.Add("finding the role behind an instance profile", "instances", i.ID, errNotListed)
			}
		}
	}
	return machines, byAddress
}
