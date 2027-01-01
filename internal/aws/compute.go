package aws

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

type ecsService struct {
	ServiceArn, ServiceName, ClusterArn, TaskDefinition, LaunchType string
	CreatedAt                                                       json.Number
	LoadBalancers                                                   []struct{ TargetGroupArn string }
	NetworkConfiguration                                            *struct {
		AwsvpcConfiguration *struct {
			Subnets, SecurityGroups []string
			AssignPublicIP          string `json:"assignPublicIp"`
		}
	}
}

type containerDefinition struct {
	Name, Image, User string
	Privileged        *bool
	Environment       []struct{ Name, Value string }
	LogConfiguration  *struct{ LogDriver string }
	LinuxParameters   *struct {
		Capabilities *struct{ Add []string }
	}
	MountPoints []struct {
		SourceVolume, ContainerPath string
		ReadOnly                    bool
	}
}

type taskDefinition struct {
	TaskRoleArn, NetworkMode, PidMode string
	ContainerDefinitions              []containerDefinition
	Volumes                           []struct {
		Name string
		Host *struct{ SourcePath string }
	}
}

func (s *scan) readECS(ctx context.Context, region string) apply {
	var clusters []string
	type clusterPage struct {
		ClusterArns []string `json:"clusterArns"`
		NextToken   string   `json:"nextToken"`
	}
	err := jsonPages(ctx, s, region, "ecs:ListClusters", "nextToken", map[string]any{"maxResults": 100}, func(p *clusterPage) string {
		clusters = append(clusters, p.ClusterArns...)
		return p.NextToken
	})
	s.fail("ecs:ListClusters", "regions", region, err)
	perCluster := gather(ctx, clusters, func(ctx context.Context, cluster string) []ecsService {
		var arns []string
		type servicePage struct {
			ServiceArns []string `json:"serviceArns"`
			NextToken   string   `json:"nextToken"`
		}
		err := jsonPages(ctx, s, region, "ecs:ListServices", "nextToken", map[string]any{"cluster": cluster, "maxResults": 100}, func(p *servicePage) string {
			arns = append(arns, p.ServiceArns...)
			return p.NextToken
		})
		s.fail("ecs:ListServices", "clusters", lastPart(cluster), err)
		var out []ecsService
		for batch := range slices.Chunk(arns, 10) { // the most one request takes
			var page struct {
				Services []ecsService `json:"services"`
				Failures []struct {
					Reason string `json:"reason"`
				} `json:"failures"`
			}
			in := map[string]any{"cluster": cluster, "services": batch}
			if err := s.client.json(ctx, request{op: "ecs:DescribeServices", region: region, body: in}, &page); err != nil {
				s.fail("ecs:DescribeServices", "clusters", lastPart(cluster), err)
				continue
			}
			for _, f := range page.Failures {
				s.gaps.Add("ecs:DescribeServices", "clusters", lastPart(cluster), errors.New(model.Short(f.Reason, 64)))
			}
			out = append(out, page.Services...)
		}
		return out
	})
	services := slices.Concat(perCluster...)
	names := make([]string, 0, len(services))
	for _, v := range services {
		names = append(names, v.TaskDefinition)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	read := gather(ctx, names, func(ctx context.Context, name string) *taskDefinition {
		var out struct {
			TaskDefinition *taskDefinition `json:"taskDefinition"`
		}
		if err := s.client.json(ctx, request{op: "ecs:DescribeTaskDefinition", region: region, body: map[string]any{"taskDefinition": name}}, &out); err != nil {
			s.fail("ecs:DescribeTaskDefinition", "task definitions", lastPart(name), err)
			return nil
		}
		return out.TaskDefinition
	})
	tasks := map[string]*taskDefinition{}
	for i, name := range names {
		tasks[name] = read[i]
	}
	return func() {
		for _, v := range services {
			if strings.HasPrefix(v.ServiceArn, "arn:") {
				s.addService(region, v, tasks[v.TaskDefinition])
			}
		}
	}
}

// imageNode names an image by its digest, or by the reference when it has none.
func imageNode(reference string) string {
	if _, digest, found := strings.Cut(reference, "@sha256:"); found && len(digest) == 64 && strings.Trim(digest, "0123456789abcdef") == "" {
		return model.ImageNodeID("sha256:" + digest)
	}
	return model.ImageNodeID("ref:" + model.Short(reference, 512))
}

// taskFacts judges the containers of a task.
func taskFacts(p map[string]any, t *taskDefinition) (images, env []string) {
	p[model.PropHostNetwork] = t.NetworkMode == "host"
	p[model.PropHostPID] = t.PidMode == "host"
	privileged, logging, root, named := false, len(t.ContainerDefinitions) > 0, false, len(t.ContainerDefinitions) > 0
	for _, c := range t.ContainerDefinitions {
		var added []string
		if c.LinuxParameters != nil && c.LinuxParameters.Capabilities != nil {
			added = c.LinuxParameters.Capabilities.Add
		}
		privileged = privileged || workload.Privileged(c.Privileged != nil && *c.Privileged, added)
		logging = logging && c.LogConfiguration != nil
		// Without a user the image decides, which is not read.
		if c.User == "" {
			named = false
		} else {
			root = root || workload.IsRoot(c.User)
		}
		if c.Image != "" {
			images = append(images, model.Short(c.Image, 512))
		}
		for _, e := range c.Environment {
			env = append(env, e.Name+"="+e.Value)
		}
	}
	p[model.PropPrivileged], p[model.PropLogging] = privileged, logging
	switch {
	case root:
		p[model.PropIsRoot] = true
	case named:
		p[model.PropIsRoot] = false
	}
	slices.Sort(env)
	return images, env
}

// serviceExposure judges the network of tasks that have interfaces of their own,
// and returns the ports that are known to be open. A task can have an IPv6
// address whether or not it has a public IPv4 one, and which address it has is
// not read.
func serviceExposure(p map[string]any, n *network, subnets, groups []string, public bool) []string {
	p[model.PropPublicEndpoint] = public
	if n == nil {
		return nil
	}
	// Without a group of its own, a service is in the default group of its VPC.
	if len(groups) == 0 {
		groups = n.defaultGroup(subnets)
	}
	v6 := n.mayHaveV6(subnets)
	var byV6 reach
	if v6 {
		byV6 = n.reachable(endpoint{subnets: subnets, groups: groups, v6: true}, nil)
	}
	mayBeOpenByV6 := v6 && (byV6.exposed() || !byV6.known)
	if public {
		byV4 := n.reachable(endpoint{subnets: subnets, groups: groups, v4: true}, nil)
		if byV4.exposed() || !mayBeOpenByV6 {
			// Ports that only an IPv6 address reaches may be open too.
			byV4.partial = byV4.partial || mayBeOpenByV6 && (!byV6.known || !byV6.ports.minus(byV4.ports).empty())
			return exposure(p, byV4)
		}
	} else if !mayBeOpenByV6 {
		p[model.PropExposed], p[model.PropOpenPorts], p[model.PropExposureReason] = false, []string{}, "its tasks have no public address"
		return nil
	}
	p[model.PropExposureReason] = "its tasks may have IPv6 addresses, which are not read"
	return nil
}

func (s *scan) addService(region string, v ecsService, t *taskDefinition) {
	p := map[string]any{}
	setEpoch(p, model.PropCreatedAt, v.CreatedAt)
	var images, env []string
	if t != nil {
		images, env = taskFacts(p, t)
		if len(images) > 0 {
			p[model.PropImage], p[model.PropImages] = images[0], images
		}
	}
	var open []string
	if v.NetworkConfiguration != nil && v.NetworkConfiguration.AwsvpcConfiguration != nil {
		c := v.NetworkConfiguration.AwsvpcConfiguration
		open = serviceExposure(p, s.nets[region], c.Subnets, c.SecurityGroups, c.AssignPublicIP == "ENABLED")
	} else if t != nil {
		p[model.PropExposureReason] = "its tasks use the network of their machines"
	}
	id := s.node(model.NodeWorkload, v.ServiceArn, v.ServiceName, region, "AWS::ECS::Service", p)
	if open != nil {
		s.expose(id, open)
	}
	routed := map[[2]string]bool{}
	for _, lb := range v.LoadBalancers {
		for _, from := range s.targetGroups[lb.TargetGroupArn] {
			s.route(routed, from, id)
		}
	}
	if t == nil {
		return
	}
	s.runsAs(id, t.TaskRoleArn)
	workload.AddSecrets(s.b, id, id, env)
	for _, ref := range images {
		image := imageNode(ref)
		s.b.Add(model.Node{ID: image, Type: model.NodeImage, Label: ref, Properties: map[string]any{model.PropImage: ref}})
		s.b.Link(id, model.EdgeUsesImage, image, nil)
	}
	// A directory of the machine that a container mounts.
	host := map[string]string{}
	for _, volume := range t.Volumes {
		if volume.Host != nil && strings.HasPrefix(volume.Host.SourcePath, "/") {
			host[volume.Name] = volume.Host.SourcePath
		}
	}
	for _, c := range t.ContainerDefinitions {
		for _, m := range c.MountPoints {
			if source, ok := host[m.SourceVolume]; ok {
				workload.AddMount(s.b, id, model.Short(v.ClusterArn, 512), model.Short(source, 512), model.Short(m.ContainerPath, 512), !m.ReadOnly)
			}
		}
	}
}
