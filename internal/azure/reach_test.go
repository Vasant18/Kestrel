package azure_test

import (
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func balancers() string { return under("Microsoft.Network/loadBalancers") }
func groups() string    { return under("Microsoft.Network/networkSecurityGroups") }
func gateways() string  { return under("Microsoft.Network/applicationGateways") }
func allOfSubnet() string {
	return `"destinationAddressPrefix":"*","destinationPortRanges":["22","443","8080"]`
}

// With a floating address the packet keeps the balancer's address, so that is
// what the machine's groups see.
func TestFloatingAddress(t *testing.T) {
	// Neither the subnet nor the virtual network holds that address.
	for destination, want := range map[string]bool{"203.0.113.11": true, "10.0.0.0/24": false, "VirtualNetwork": false} {
		f := newFake(t)
		f.alter(t, balancers(), `"backendPort":8080`, `"backendPort":8080,"enableFloatingIP":true`)
		f.alter(t, groups(), allOfSubnet(), `"destinationAddressPrefix":"`+destination+`","destinationPortRanges":["8080"]`)
		scan := scanOf(t, f, nil)
		if got := node(t, scan, model.NodeMachine, backVM)[model.PropExposed]; got != want {
			t.Errorf("a rule to %s: machine %v", destination, got)
		}
		if got := node(t, scan, model.NodeLoadBalancer, lbID)[model.PropExposed]; got != want {
			t.Errorf("a rule to %s: balancer %v", destination, got)
		}
	}
}

// The group of a gateway's subnet may name the gateway's public address.
func TestGatewayRuleToThePublicAddress(t *testing.T) {
	f := newFake(t)
	id := rg("Microsoft.Network/applicationGateways/gw")
	own := vnet + "/subnets/gw"
	nsg := rg("Microsoft.Network/networkSecurityGroups/gw-nsg")
	f.alter(t, under("Microsoft.Network/virtualNetworks"), `"subnets":[`, `"subnets":[{"id":"`+own+`","properties":{"addressPrefix":"10.0.1.0/24","networkSecurityGroup":{"id":"`+nsg+`"}}},`)
	f.more(t, groups(), res(nsg, "", `"securityRules":[`+strings.Replace(rule("c", "Allow", "100", "Internet", `"443"`), `"destinationAddressPrefix":"*"`, `"destinationAddressPrefix":"203.0.113.11"`, 1)+`],"subnets":[{"id":"`+own+`"}]`))
	f.answers[gateways()] = values(res(id, "",
		`"gatewayIPConfigurations":[{"properties":{"subnet":{"id":"`+own+`"}}}],"frontendIPConfigurations":[{"id":"f","properties":{"publicIPAddress":{"id":"`+lbPIP+`"}}}],`+
			`"frontendPorts":[{"id":"p","properties":{"port":443}}],"httpListeners":[{"id":"l","properties":{"frontendIPConfiguration":{"id":"f"},"frontendPort":{"id":"p"}}}]`))
	if got := node(t, scanOf(t, f, nil), model.NodeLoadBalancer, id)[model.PropExposed]; got != true {
		t.Errorf("gateway: %v", got)
	}
}

// A pool may list addresses in a network instead of interfaces.
func TestPoolByAddress(t *testing.T) {
	members := `"backendIPConfigurations":[{"id":"` + backNIC + `/ipConfigurations/one"}]`
	byAddress := func(ip, network string) string {
		return `"loadBalancerBackendAddresses":[{"name":"a","properties":{"ipAddress":"` + ip + `","virtualNetwork":{"id":"` + network + `"}}}]`
	}
	for _, c := range []struct {
		name, pool string
		exposed    any // of the machine
		complete   bool
	}{
		{"the machine's address", byAddress("10.0.0.5", vnet), true, true},
		{"the same address in another network", byAddress("10.0.0.5", vnet+"-other"), false, false},
		{"an address of nothing that was read", byAddress("10.0.0.99", vnet), false, false},
	} {
		f := newFake(t)
		f.alter(t, balancers(), members, c.pool)
		scan := scanOf(t, f, nil)
		if got := node(t, scan, model.NodeMachine, backVM)[model.PropExposed]; got != c.exposed {
			t.Errorf("%s: machine %v", c.name, got)
		}
		if scan.Complete != c.complete {
			t.Errorf("%s: complete %v, %q", c.name, scan.Complete, scan.Warnings)
		}
		if v, ok := node(t, scan, model.NodeLoadBalancer, lbID)[model.PropExposed]; !c.complete && ok {
			t.Errorf("%s: balancer exposed is %v", c.name, v)
		}
	}
}

func TestBalancerWithUnreadParts(t *testing.T) {
	for _, list := range []string{"Microsoft.Network/virtualNetworks", "Microsoft.Compute/virtualMachines"} {
		f := newFake(t)
		f.status[under(list)] = 403
		scan := scanOf(t, f, nil)
		if v, ok := node(t, scan, model.NodeLoadBalancer, lbID)[model.PropExposed]; ok {
			t.Errorf("without %s the balancer's exposure is %v", list, v)
		}
	}
}

// A subnet that is not among those read, such as one of another subscription,
// may have a security group that blocks: nothing is said about what is behind it.
func TestSubnetElsewhere(t *testing.T) {
	f := newFake(t)
	f.alter(t, under("Microsoft.Network/networkInterfaces"), `"privateIPAddress":"10.0.0.5","subnet":{"id":"`+subnetID,
		`"privateIPAddress":"10.0.0.5","subnet":{"id":"`+subnetID+`-elsewhere`)
	scan := scanOf(t, f, nil)
	for _, n := range []struct {
		typ model.NodeType
		id  string
	}{{model.NodeMachine, backVM}, {model.NodeLoadBalancer, lbID}} {
		if v, ok := node(t, scan, n.typ, n.id)[model.PropExposed]; ok {
			t.Errorf("%s: exposed is %v", n.id[strings.LastIndexByte(n.id, '/')+1:], v)
		}
	}
}

// Two halves of the addresses are all of them, for an API server too.
func TestClusterRangesThatCoverEverything(t *testing.T) {
	f := newFake(t)
	f.alter(t, under("Microsoft.ContainerService/managedClusters"), `"apiServerAccessProfile":{}`,
		`"apiServerAccessProfile":{"authorizedIPRanges":["0.0.0.0/1","128.0.0.0/1"]}`)
	if got := node(t, scanOf(t, f, nil), model.NodeCluster, rg("Microsoft.ContainerService/managedClusters/aks"))[model.PropExposed]; got != true {
		t.Errorf("cluster: %v", got)
	}
}

func TestEveryTCPPort(t *testing.T) {
	f := newFake(t)
	f.alter(t, groups(), `"destinationPortRanges":["22","443","8080"]`, `"destinationPortRanges":["*"]`)
	f.alter(t, groups(), `"destinationPortRanges":["22"]`, `"destinationPortRanges":["*"]`)
	found := findings(t, scanOf(t, f, nil))
	if !found["AZURE-NET-002"]["web"] {
		t.Errorf("every TCP port is not reported: %v", found["AZURE-NET-002"])
	}
}
