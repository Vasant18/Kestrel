package azure

import (
	"context"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	computeVersion = "2024-11-01"
	diskVersion    = "2024-03-02"
)

type uefi struct {
	SecureBoot *bool `json:"secureBootEnabled"`
}

type securityProfile struct {
	UEFI *uefi `json:"uefiSettings"`
}

type linuxProfile struct {
	LinuxConfiguration *struct {
		NoPassword *bool `json:"disablePasswordAuthentication"`
	} `json:"linuxConfiguration"`
}

type vmProps struct {
	TimeCreated     string           `json:"timeCreated"`
	OSProfile       *linuxProfile    `json:"osProfile"`
	SecurityProfile *securityProfile `json:"securityProfile"`
	StorageProfile  struct {
		OSDisk struct {
			OSType string `json:"osType"`
		} `json:"osDisk"`
	} `json:"storageProfile"`
	NetworkProfile struct {
		NetworkInterfaces []ref `json:"networkInterfaces"`
	} `json:"networkProfile"`
	InstanceView *struct {
		Statuses []struct {
			Code string `json:"code"`
		} `json:"statuses"`
	} `json:"instanceView"`
}

type scaleSetProps struct {
	VirtualMachineProfile *struct {
		OSProfile       *linuxProfile    `json:"osProfile"`
		SecurityProfile *securityProfile `json:"securityProfile"`
		StorageProfile  struct {
			OSDisk struct {
				OSType string `json:"osType"`
			} `json:"osDisk"`
		} `json:"storageProfile"`
		NetworkProfile struct {
			Interfaces []struct {
				Properties struct {
					NetworkSecurityGroup *ref `json:"networkSecurityGroup"`
					IPConfigurations     []struct {
						Properties struct {
							Subnet   *ref      `json:"subnet"`
							PublicIP *struct{} `json:"publicIPAddressConfiguration"`
							Pools    []ref     `json:"loadBalancerBackendAddressPools"`
							Groups   []ref     `json:"applicationSecurityGroups"`
						} `json:"properties"`
					} `json:"ipConfigurations"`
				} `json:"properties"`
			} `json:"networkInterfaceConfigurations"`
		} `json:"networkProfile"`
	} `json:"virtualMachineProfile"`
}

func (s *scan) compute(ctx context.Context) {
	s.virtualMachines(ctx)
	s.scaleSets(ctx)
	s.disks(ctx)
}

// powerStates reads which machines run. It is a second list, because the first
// does not say.
func (s *scan) powerStates(ctx context.Context) map[string]string {
	const op = "Microsoft.Compute/virtualMachines/list"
	all, err := pages[item[vmProps]](ctx, s.c, op, "/subscriptions/"+s.source.ID+"/providers/Microsoft.Compute/virtualMachines",
		computeVersion, map[string][]string{"statusOnly": {"true"}})
	s.gap(op, "subscriptions", "power states of "+s.source.ID, err)
	out := map[string]string{}
	for _, vm := range all {
		if vm.Properties.InstanceView == nil {
			continue
		}
		for _, st := range vm.Properties.InstanceView.Statuses {
			if state, ok := strings.CutPrefix(st.Code, "PowerState/"); ok {
				out[strings.ToLower(vm.ID)] = lower(state)
			}
		}
	}
	return out
}

func machineProps(os string, profile *linuxProfile, security *securityProfile) map[string]any {
	props := map[string]any{}
	if os != "" {
		props[model.PropOS] = lower(os)
	}
	if profile != nil && profile.LinuxConfiguration != nil {
		// Azure takes a password unless it is told not to.
		props[model.PropAzurePasswordLogin] = !or(profile.LinuxConfiguration.NoPassword, false)
	}
	boot := security != nil && security.UEFI != nil && or(security.UEFI.SecureBoot, false)
	props[model.PropAzureSecureBoot] = boot
	return props
}

func (s *scan) virtualMachines(ctx context.Context) {
	vms, whole := listed[vmProps](ctx, s, "Microsoft.Compute/virtualMachines", computeVersion)
	s.access.partialMachines = s.access.partialMachines || !whole
	if len(vms) == 0 {
		return
	}
	states := s.powerStates(ctx)
	for _, vm := range vms {
		p := vm.Properties
		props := machineProps(p.StorageProfile.OSDisk.OSType, p.OSProfile, p.SecurityProfile)
		key := strings.ToLower(vm.ID)
		props[model.PropInstanceID] = "azure:" + key
		if state, ok := states[key]; ok {
			props[model.PropStatus] = state
			props[model.PropRunning] = state == "running"
		}
		setTime(props, model.PropCreatedAt, p.TimeCreated)
		node := s.add(model.NodeMachine, vm.head, "Microsoft.Compute/virtualMachines", true, props)

		m := &machine{node: node, id: key, name: vm.Name, known: s.net.haveNICs && s.net.haveNSGs && s.net.haveSubnets}
		for _, r := range p.NetworkProfile.NetworkInterfaces {
			nic, ok := s.net.nics[r.key()]
			if !ok {
				m.known = false
				continue
			}
			faces, known := s.ifaces(nic)
			m.faces = append(m.faces, faces...)
			m.known = m.known && known
		}
		s.access.machines = append(s.access.machines, m)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: key, Type: model.NodeMachine, Kind: rbac.Machine,
			Holds: s.holds(node, vm.head),
		})
	}
}

func (s *scan) scaleSets(ctx context.Context) {
	sets, whole := listed[scaleSetProps](ctx, s, "Microsoft.Compute/virtualMachineScaleSets", computeVersion)
	s.access.partialMachines = s.access.partialMachines || !whole
	for _, set := range sets {
		key := strings.ToLower(set.ID)
		profile := set.Properties.VirtualMachineProfile
		props := map[string]any{}
		if profile != nil {
			props = machineProps(profile.StorageProfile.OSDisk.OSType, profile.OSProfile, profile.SecurityProfile)
		}
		props[model.PropInstanceID] = "azure:" + key
		node := s.add(model.NodeMachine, set.head, "Microsoft.Compute/virtualMachineScaleSets", true, props)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: node, ID: key, Type: model.NodeMachine, Kind: rbac.ScaleSet,
			Holds: s.holds(node, set.head),
		})
		if profile == nil {
			// A flexible scale set without a profile: its machines are listed one by one.
			continue
		}
		m := &machine{node: node, id: key, name: set.Name, known: s.net.haveNSGs && s.net.haveSubnets}
		for _, nic := range profile.NetworkProfile.Interfaces {
			own := nic.Properties.NetworkSecurityGroup.key()
			for _, c := range nic.Properties.IPConfigurations {
				p := c.Properties
				sub, ok := s.net.subnets[p.Subnet.key()]
				m.known = m.known && ok
				f := iface{to: target{addresses: sub.prefixes}, subnet: p.Subnet.key(), unread: !ok}
				for _, id := range []string{sub.nsg, own} {
					if id != "" {
						f.nsgs = append(f.nsgs, id)
					}
				}
				for _, g := range p.Groups {
					f.to.groups = append(f.to.groups, strings.ToLower(g.ID))
				}
				for _, pool := range p.Pools {
					m.pools = append(m.pools, strings.ToLower(pool.ID))
				}
				// An address of its own for every instance, of the Standard kind.
				if p.PublicIP != nil {
					f.publicIP = instancePublicIP
				}
				m.faces = append(m.faces, f)
			}
		}
		s.access.machines = append(s.access.machines, m)
	}
}

// instancePublicIP stands for the public addresses of a scale set's instances,
// which are not listed with the other public addresses.
const instancePublicIP = "per instance"

type diskProps struct {
	TimeCreated string `json:"timeCreated"`
	DiskState   string `json:"diskState"`
	Encryption  *struct {
		Type string `json:"type"`
	} `json:"encryption"`
	NetworkAccessPolicy string `json:"networkAccessPolicy"`
	PublicNetworkAccess string `json:"publicNetworkAccess"`
}

func (s *scan) disks(ctx context.Context) {
	for _, kind := range []struct {
		name string
		node model.NodeType
	}{{"disks", model.NodeDisk}, {"snapshots", model.NodeSnapshot}} {
		all, _ := listed[diskProps](ctx, s, "Microsoft.Compute/"+kind.name, diskVersion)
		for _, d := range all {
			p := d.Properties
			props := map[string]any{}
			if e := p.Encryption; e != nil && e.Type != "" {
				// Azure encrypts every managed disk; the type says whose key.
				props[model.PropEncrypted] = true
				props[model.PropCustomerKey] = strings.Contains(e.Type, "CustomerKey")
			}
			if p.NetworkAccessPolicy != "" {
				// Whether an export link, once made, works from anywhere.
				props[model.PropPublicEndpoint] = p.NetworkAccessPolicy == "AllowAll" && !strings.EqualFold(p.PublicNetworkAccess, "Disabled")
			}
			if p.DiskState != "" {
				props[model.PropStatus] = lower(p.DiskState)
			}
			setTime(props, model.PropCreatedAt, p.TimeCreated)
			node := s.add(kind.node, d.head, "Microsoft.Compute/"+kind.name, true, props)
			s.access.resources = append(s.access.resources, rbac.Resource{
				Node: node, ID: strings.ToLower(d.ID), Type: kind.node, Kind: rbac.Disk,
			})
		}
	}
}

// basicSKU reports a public address or balancer of the retired Basic kind,
// which does not block what no rule blocks.
func basicSKU(name string) bool { return strings.EqualFold(name, "Basic") }

func contains(list []string, s string) bool { return slices.Contains(list, s) }
