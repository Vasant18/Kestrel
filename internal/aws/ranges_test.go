package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// ingress is a security group that lets the ranges reach one TCP port.
func ingress(id string, port string, ranges ...string) string {
	var v4, v6 strings.Builder
	for _, r := range ranges {
		if strings.Contains(r, ":") {
			v6.WriteString("<item><cidrIpv6>" + r + "</cidrIpv6></item>")
		} else {
			v4.WriteString("<item><cidrIp>" + r + "</cidrIp></item>")
		}
	}
	return "<item><groupId>" + id + "</groupId><groupName>web</groupName><vpcId>vpc-1</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>" + port +
		"</fromPort><toPort>" + port + "</toPort><ipRanges>" + v4.String() + "</ipRanges><ipv6Ranges>" + v6.String() + "</ipv6Ranges></item></ipPermissions></item>"
}

func aclRule(number, action, cidr string) string {
	return "<item><ruleNumber>" + number + "</ruleNumber><protocol>-1</protocol><ruleAction>" + action + "</ruleAction><egress>false</egress><cidrBlock>" + cidr + "</cidrBlock></item>"
}

// Ranges that together cover every address open a port to every address.
func TestRangesThatCoverEveryAddress(t *testing.T) {
	const groupNode = "firewall:aws:arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"
	groups := func(list ...string) map[string]reply {
		return map[string]reply{"ec2:DescribeSecurityGroups@us-east-1": groupsAnswer(strings.Join(list, ""))}
	}
	acl := func(entries ...string) map[string]reply {
		return map[string]reply{"ec2:DescribeNetworkAcls@us-east-1": ok(aclXML(strings.Join(entries, "")))}
	}
	twoGroups := groups(ingress("sg-1", "22", "0.0.0.0/1"), ingress("sg-2", "22", "128.0.0.0/1"))
	twoGroups["ec2:DescribeInstances@us-east-1"] = ok(strings.Replace(exposedAccount()["ec2:DescribeInstances@us-east-1"].body,
		"<groupSet><item><groupId>sg-1</groupId></item></groupSet>", "<groupSet><item><groupId>sg-1</groupId></item><item><groupId>sg-2</groupId></item></groupSet>", 1))
	tests := []struct {
		name    string
		change  map[string]reply
		exposed bool
	}{
		{"halves", groups(ingress("sg-1", "22", "0.0.0.0/1", "128.0.0.0/1")), true},
		{"four quarters", groups(ingress("sg-1", "22", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2")), true},
		{"a half and two quarters", groups(ingress("sg-1", "22", "128.0.0.0/1", "0.0.0.0/2", "64.0.0.0/2")), true},
		{"one quarter missing", groups(ingress("sg-1", "22", "128.0.0.0/1", "0.0.0.0/2")), false},
		{"a half", groups(ingress("sg-1", "22", "0.0.0.0/1")), false},
		{"halves in two groups", twoGroups, true},
		{"the ACL allows halves", acl(aclRule("100", "allow", "0.0.0.0/1"), aclRule("101", "allow", "128.0.0.0/1")), true},
		{"the ACL denies halves first", acl(aclRule("50", "deny", "0.0.0.0/1"), aclRule("60", "deny", "128.0.0.0/1"), aclRule("100", "allow", "0.0.0.0/0")), false},
		{"the ACL denies one half first", acl(aclRule("50", "deny", "0.0.0.0/1"), aclRule("100", "allow", "0.0.0.0/0")), true},
		{"the ACL allows one half", acl(aclRule("100", "allow", "0.0.0.0/1")), false},
	}
	for _, tt := range tests {
		answers := exposedAccount()
		for k, v := range tt.change {
			answers[k] = v
		}
		_, scan := scanFake(t, answers)
		if got := find(t, scan, machineNode).Properties[model.PropExposed]; got != tt.exposed {
			t.Errorf("%s: exposed = %v", tt.name, got)
		}
	}

	answers := exposedAccount()
	answers["ec2:DescribeSecurityGroups@us-east-1"] = groupsAnswer(ingress("sg-1", "22", "::/1", "8000::/1"))
	_, scan := scanFake(t, answers)
	expect(t, scan, groupNode, map[string]any{model.PropAWSIngressV6: []string{"tcp/22"}, model.PropAWSIngressV4: []string{}})
}

func TestEndpointOpenInHalves(t *testing.T) {
	answers := everyService()
	answers["eks:DescribeCluster/prod"] = ok(strings.Replace(answers["eks:DescribeCluster/prod"].body, `["0.0.0.0/0"]`, `["0.0.0.0/1","128.0.0.0/1"]`, 1))
	_, scan := scanFake(t, answers)
	expect(t, scan, "cluster:aws:arn:aws:eks:us-east-1:111122223333:cluster/prod", map[string]any{model.PropExposed: true})
}

func TestOpenToEveryAddress(t *testing.T) {
	tcp := func(from, to int) portSet { return portSet{tcp: []span{{from, to}}} }
	tests := []struct {
		name   string
		blocks []block
		want   []string
	}{
		{"nothing", nil, []string{}},
		{"all at once", []block{blockOf("0.0.0.0/0", tcp(22, 22))}, []string{"tcp/22"}},
		// Only the ports that both halves allow are open to every address.
		{"halves with different ports", []block{blockOf("0.0.0.0/1", tcp(20, 30)), blockOf("128.0.0.0/1", tcp(25, 40))}, []string{"tcp/25-30"}},
		{"a whole rule beside halves", []block{blockOf("0.0.0.0/0", tcp(443, 443)), blockOf("0.0.0.0/1", tcp(22, 22)), blockOf("128.0.0.0/1", tcp(22, 22))}, []string{"tcp/22", "tcp/443"}},
		{"down to one address", append(without32(), blockOf("255.255.255.255/32", tcp(22, 22))), []string{"tcp/22"}},
		{"down to one address, which is missing", without32(), []string{}},
		{"the other family", []block{blockOf("::/0", tcp(22, 22))}, []string{}},
		{"not a range", []block{blockOf("everyone", tcp(22, 22))}, []string{}},
	}
	for _, tt := range tests {
		if got := openToEvery(anyV4, tt.blocks).list(); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// without32 is every IPv4 address but the last, on port 22, one block of each
// size.
func without32() []block {
	var out []block
	for _, cidr := range strings.Fields(`0.0.0.0/1 128.0.0.0/2 192.0.0.0/3 224.0.0.0/4 240.0.0.0/5 248.0.0.0/6 252.0.0.0/7 254.0.0.0/8
		255.0.0.0/9 255.128.0.0/10 255.192.0.0/11 255.224.0.0/12 255.240.0.0/13 255.248.0.0/14 255.252.0.0/15 255.254.0.0/16
		255.255.0.0/17 255.255.128.0/18 255.255.192.0/19 255.255.224.0/20 255.255.240.0/21 255.255.248.0/22 255.255.252.0/23 255.255.254.0/24
		255.255.255.0/25 255.255.255.128/26 255.255.255.192/27 255.255.255.224/28 255.255.255.240/29 255.255.255.248/30 255.255.255.252/31 255.255.255.254/32`) {
		out = append(out, blockOf(cidr, portSet{tcp: []span{{22, 22}}}))
	}
	return out
}
