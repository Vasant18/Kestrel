package collector

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/dockerapi"
	"github.com/Vasant18/Kestrel/internal/model"
)

// Docker collects the running containers, their published ports, host mounts
// and secret-looking variables.
type Docker struct {
	client   *dockerapi.Client
	warnings []string
}

func NewDocker(client *dockerapi.Client) *Docker { return &Docker{client: client} }

func (d *Docker) Warnings() []string { return clone(d.warnings) }

type container struct {
	data      *dockerapi.Container
	id        string
	published []string
	reachable []string // the published bindings that are not on loopback
	exposed   bool
	reason    string
}

func (d *Docker) Collect(ctx context.Context) ([]model.Node, []model.Edge, error) {
	d.warnings = nil
	list, err := d.client.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	var all []*container
	for _, s := range list {
		data, err := d.client.Inspect(ctx, s.ID)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err != nil {
			d.warnings = append(d.warnings, fmt.Sprintf("container %s could not be inspected: %s", short(model.ShortID(s.ID), 12), short(err.Error(), 300)))
			continue
		}
		d.resolveVolumes(ctx, data)
		all = append(all, inspectExposure(s.ID, data))
	}
	slices.SortFunc(all, func(a, b *container) int {
		return cmp.Or(cmp.Compare(a.data.Name, b.data.Name), cmp.Compare(a.id, b.id))
	})
	d.shareNetworks(all)
	d.swarmTasks(all)

	s := newSet()
	for _, c := range all {
		addContainer(s, c)
	}
	return s.nodes, s.edges, nil
}

func inspectExposure(id string, data *dockerapi.Container) *container {
	c := &container{data: data, id: id}
	for port, bindings := range data.NetworkSettings.Ports {
		for _, b := range bindings {
			host := b.HostIP
			if host == "" {
				host = "0.0.0.0"
			}
			text := net.JoinHostPort(host, b.HostPort) + "->" + port
			c.published = append(c.published, text)
			if !loopback(b.HostIP) {
				c.reachable = append(c.reachable, text)
			}
		}
	}
	slices.Sort(c.published)
	slices.Sort(c.reachable)
	switch {
	case data.HostConfig.NetworkMode == "host":
		c.exposed, c.reason = true, "host network: listening ports are not visible to Docker"
	case len(c.reachable) > 0:
		c.exposed, c.reason = true, "published beyond localhost: "+strings.Join(c.reachable, ", ")
	}
	return c
}

// loopback reports whether a binding address is reachable only from the host.
// An address that cannot be read counts as reachable.
func loopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// swarmTasks reports the containers whose exposure cannot be read: a Swarm
// service publishes ports without them showing on its containers.
func (d *Docker) swarmTasks(all []*container) {
	for _, c := range all {
		if !c.exposed && c.data.Config.Labels["com.docker.swarm.service.id"] != "" {
			d.warnings = append(d.warnings, fmt.Sprintf("whether %s is reachable is unknown: it belongs to a Swarm service, whose published ports do not show on the container", short(c.data.Name, 128)))
		}
	}
}

// resolveVolumes turns a volume that really is a host directory or device into
// the bind mount it amounts to.
func (d *Docker) resolveVolumes(ctx context.Context, data *dockerapi.Container) {
	for i, m := range data.Mounts {
		if m.Type != "volume" || m.Driver != "local" {
			continue
		}
		volume, err := d.client.Volume(ctx, m.Name)
		if err != nil {
			d.warnings = append(d.warnings, fmt.Sprintf("what %s mounts at %s is unknown: %s", short(data.Name, 128), short(m.Destination, 200), short(err.Error(), 300)))
			continue
		}
		if source := hostSource(volume.Options); source != "" {
			data.Mounts[i].Type, data.Mounts[i].Source = "bind", source
		}
	}
}

// hostSource returns the host path a local volume's options mount, or "".
func hostSource(options map[string]string) string {
	device := options["device"]
	if !path.IsAbs(device) {
		return "" // none, or an NFS ":/export"
	}
	mount := strings.Split(options["o"], ",")
	bind := slices.Contains(mount, "bind") || slices.Contains(mount, "rbind")
	// A CIFS share is written //server/share.
	if !bind && strings.HasPrefix(device, "//") {
		return ""
	}
	return device
}

// shareNetworks exposes containers that join the network of an exposed one.
func (d *Docker) shareNetworks(all []*container) {
	find := func(ref string) *container {
		for _, c := range all {
			if c.id == ref || c.data.Name == ref {
				return c
			}
		}
		return nil
	}
	for _, c := range all {
		ref, ok := strings.CutPrefix(c.data.HostConfig.NetworkMode, "container:")
		if !ok || c.exposed {
			continue
		}
		owner := c
		for range len(all) {
			ref, ok = strings.CutPrefix(owner.data.HostConfig.NetworkMode, "container:")
			if !ok {
				break
			}
			next := find(ref)
			if next == nil {
				d.warnings = append(d.warnings, fmt.Sprintf("container %s shares the network of a container that was not listed, so its exposure is unknown", short(c.data.Name, 128)))
				break
			}
			owner = next
		}
		if owner != c && owner.exposed {
			c.exposed, c.reason = true, "shares the network of exposed container "+short(owner.data.Name, 128)
			c.reachable = owner.reachable
		}
	}
}

func addContainer(s *set, c *container) {
	data := c.data
	nodeID := model.ContainerNodeID(c.id)
	if c.exposed {
		s.add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	}
	s.add(model.Node{
		ID:    nodeID,
		Type:  model.NodeContainer,
		Label: data.Name,
		Properties: map[string]any{
			model.PropContainerID:    c.id,
			model.PropImage:          data.Config.Image,
			model.PropImageID:        data.Image,
			model.PropUser:           data.Config.User,
			model.PropIsRoot:         isRoot(data.Config.User),
			model.PropPrivileged:     privileged(data.HostConfig.Privileged, data.HostConfig.CapAdd),
			model.PropHostNetwork:    data.HostConfig.NetworkMode == "host",
			model.PropExposed:        c.exposed,
			model.PropExposureReason: c.reason,
			model.PropPublishedPorts: c.published,
		},
	})
	if c.exposed {
		s.edges = append(s.edges, model.Edge{
			From: model.InternetID, To: nodeID, Type: model.EdgeExposes,
			Properties: map[string]any{model.PropPorts: c.reachable},
		})
	}
	addMounts(s, nodeID, data.Mounts)
	for _, name := range secretNames(data.Config.Env) {
		id := model.SecretNodeID(c.id, name)
		s.add(model.Node{ID: id, Type: model.NodeSecret, Label: name, Properties: map[string]any{model.PropEnvName: name}})
		s.edges = append(s.edges, model.Edge{From: nodeID, To: id, Type: model.EdgeHasSecret})
	}
}

func isRoot(user string) bool {
	name, _, _ := strings.Cut(user, ":")
	if name == "" || name == "root" {
		return true
	}
	uid, err := strconv.Atoi(name)
	return err == nil && uid == 0
}

func privileged(flag bool, added []string) bool {
	if flag {
		return true
	}
	for _, c := range added {
		switch strings.TrimPrefix(strings.ToUpper(c), "CAP_") {
		case "ALL", "SYS_ADMIN":
			return true
		}
	}
	return false
}

// A host path node is sensitive if any container's mount of it is. Whether one
// container's mount is sensitive is on its MOUNTS edge.
func addMounts(s *set, containerNode string, mounts []dockerapi.Mount) {
	mounts = slices.Clone(mounts)
	slices.SortFunc(mounts, func(a, b dockerapi.Mount) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Destination, b.Destination))
	})
	for _, m := range mounts {
		if m.Type != "bind" || !path.IsAbs(m.Source) {
			continue
		}
		source := path.Clean(m.Source)
		reason := sensitiveReason(source, m.RW)
		id := model.HostPathNodeID(source)
		node := s.add(model.Node{ID: id, Type: model.NodeHostPath, Label: source, Properties: map[string]any{model.PropSensitive: false}})
		edge := map[string]any{
			model.PropTarget:    m.Destination,
			model.PropReadWrite: m.RW,
			model.PropSensitive: reason != "",
		}
		if reason != "" {
			node.Properties[model.PropSensitive] = true
			node.Properties[model.PropReason] = reason
			edge[model.PropReason] = reason
		}
		s.edges = append(s.edges, model.Edge{From: containerNode, To: id, Type: model.EdgeMounts, Properties: edge})
	}
}

var (
	sensitivePaths = []string{"/etc", "/proc", "/sys", "/root", "/boot", "/dev", "/run", "/var/run", "/var/lib/docker", "/var/lib/kubelet"}
	runtimeSockets = []string{"docker.sock", "containerd.sock", "crio.sock", "podman.sock"}
	harmlessFiles  = []string{"/etc/localtime", "/etc/timezone", "/etc/resolv.conf"}
)

// sensitiveReason says why a mounted host path is sensitive, or returns "".
func sensitiveReason(source string, readWrite bool) string {
	if slices.Contains(runtimeSockets, path.Base(source)) {
		return "container runtime socket: control of the host"
	}
	if !readWrite && slices.Contains(harmlessFiles, source) {
		return ""
	}
	if source == "/" {
		return "the whole host file system"
	}
	for _, p := range sensitivePaths {
		switch {
		case source == p:
			return "sensitive host path " + p
		case strings.HasPrefix(source, p+"/"):
			return "inside sensitive host path " + p
		case strings.HasPrefix(p, source+"/"):
			return "contains sensitive host path " + p
		}
	}
	return ""
}
