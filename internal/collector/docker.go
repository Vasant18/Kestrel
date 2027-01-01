package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/dockerapi"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

// Docker collects the running containers, their published ports, host mounts
// and secret-looking variables.
type Docker struct {
	client    *dockerapi.Client
	machineID string // file that names this machine
	warnings  []string
}

func NewDocker(client *dockerapi.Client) *Docker {
	return &Docker{client: client, machineID: machineIDFile}
}

type container struct {
	data      *dockerapi.Container
	id        string
	published []string
	reachable []string // the published bindings that are not on loopback
	exposed   bool
	unknown   bool // whether it is exposed could not be read
	reason    string
}

func (d *Docker) Scan(ctx context.Context) (*model.Scan, error) {
	d.warnings = nil
	at := time.Now()
	host, err := d.host(ctx)
	if err != nil {
		return nil, err
	}
	list, err := d.client.List(ctx)
	if err != nil {
		return nil, err
	}
	var all []*container
	for _, s := range list {
		data, err := d.client.Inspect(ctx, s.ID)
		if ctx.Err() != nil {
			return nil, ctx.Err()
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
	d.swarmTasks(all)
	d.shareNetworks(all)

	b := model.NewBuilder()
	addMachine(b, host)
	for _, c := range all {
		addContainer(b, host, c)
	}
	return b.Scan(host, at, d.warnings), nil
}

// host names the machine Docker runs on.
func (d *Docker) host(ctx context.Context) (model.Source, error) {
	info, err := d.client.Info(ctx)
	id := hostID(d.machineID)
	if id == "" {
		if err != nil {
			return model.Source{}, err
		}
		if info.ID == "" {
			return model.Source{}, errors.New("docker: neither this machine nor Docker has an id to tell it from others")
		}
		id = hashID(info.ID)
	}
	return hostSource(model.SourceDocker, id, info.Name), nil
}

func inspectExposure(id string, data *dockerapi.Container) *container {
	c := &container{data: data, id: id}
	c.published, c.reachable = publishedPorts(data.NetworkSettings.Ports)
	switch {
	case data.HostConfig.NetworkMode == "host":
		c.exposed, c.reason = true, "host network: listening ports are not visible to Docker"
	case len(c.reachable) > 0:
		c.exposed, c.reason = true, "published beyond localhost: "+strings.Join(c.reachable, ", ")
	}
	return c
}

// publishedPorts lists all published ports and those published beyond this
// machine. Ports that follow each other are one entry, as "docker ps" shows
// them: a container can publish thousands.
func publishedPorts(ports map[string][]dockerapi.PortBinding) (all, reachable []string) {
	type binding struct {
		address, protocol string
		host, container   int
	}
	add := func(address, text string) {
		all = append(all, text)
		if !loopback(address) {
			reachable = append(reachable, text)
		}
	}
	var found []binding
	for port, bindings := range ports {
		number, protocol, _ := strings.Cut(port, "/")
		container, err := strconv.Atoi(number)
		for _, b := range bindings {
			address := cmp.Or(b.HostIP, "0.0.0.0")
			host, err2 := strconv.Atoi(b.HostPort)
			if err != nil || err2 != nil {
				add(address, net.JoinHostPort(address, b.HostPort)+"->"+port)
				continue
			}
			found = append(found, binding{address, protocol, host, container})
		}
	}
	slices.SortFunc(found, func(a, b binding) int {
		return cmp.Or(cmp.Compare(a.address, b.address), cmp.Compare(a.protocol, b.protocol),
			cmp.Compare(a.host, b.host), cmp.Compare(a.container, b.container))
	})
	for i := 0; i < len(found); {
		first, n := found[i], 1
		for i+n < len(found) && found[i+n] == (binding{first.address, first.protocol, first.host + n, first.container + n}) {
			n++
		}
		run := func(from int) string {
			if n == 1 {
				return strconv.Itoa(from)
			}
			return fmt.Sprintf("%d-%d", from, from+n-1)
		}
		add(first.address, net.JoinHostPort(first.address, run(first.host))+"->"+run(first.container)+"/"+first.protocol)
		i += n
	}
	slices.Sort(all)
	slices.Sort(reachable)
	return all, reachable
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
			c.unknown = true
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
		if source := boundPath(volume.Options); source != "" {
			data.Mounts[i].Type, data.Mounts[i].Source = "bind", source
		}
	}
}

// boundPath returns the host path a local volume's options mount, or "".
func boundPath(options map[string]string) string {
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
				c.unknown = true
				d.warnings = append(d.warnings, fmt.Sprintf("container %s shares the network of a container that was not listed, so its exposure is unknown", short(c.data.Name, 128)))
				break
			}
			owner = next
		}
		if owner != c && owner.exposed {
			c.exposed, c.reason = true, "shares the network of exposed container "+short(owner.data.Name, 128)
			c.reachable = owner.reachable
		}
		c.unknown = c.unknown || !c.exposed && owner.unknown
	}
}

func addContainer(b *model.Builder, host model.Source, c *container) {
	data := c.data
	nodeID := model.ContainerNodeID(c.id)
	if c.exposed {
		b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	}
	props := map[string]any{
		model.PropProvider:       model.SourceDocker,
		model.PropContainerID:    c.id,
		model.PropImage:          data.Config.Image,
		model.PropImageID:        data.Image,
		model.PropUser:           data.Config.User,
		model.PropIsRoot:         workload.IsRoot(data.Config.User),
		model.PropPrivileged:     workload.Privileged(data.HostConfig.Privileged, data.HostConfig.CapAdd),
		model.PropHostNetwork:    data.HostConfig.NetworkMode == "host",
		model.PropHostPID:        data.HostConfig.PidMode == "host",
		model.PropRunning:        true,
		model.PropPublishedPorts: c.published,
	}
	if !c.unknown {
		props[model.PropExposed] = c.exposed
		props[model.PropExposureReason] = c.reason
	}
	b.Add(model.Node{ID: nodeID, Type: model.NodeContainer, Label: data.Name, Properties: props})
	if c.exposed {
		b.Link(model.InternetID, model.EdgeExposes, nodeID, map[string]any{
			model.PropPorts: c.reachable,
			model.PropScope: model.ScopeNetwork,
		})
	}
	b.Link(nodeID, model.EdgeRunsOn, machineNodeID(host.ID), nil)
	addMounts(b, host.ID, nodeID, data.Mounts)
	workload.AddSecrets(b, nodeID, c.id, data.Config.Env)
}

func addMounts(b *model.Builder, host, containerNode string, mounts []dockerapi.Mount) {
	mounts = slices.Clone(mounts)
	slices.SortFunc(mounts, func(a, b dockerapi.Mount) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Destination, b.Destination))
	})
	for _, m := range mounts {
		if m.Type == "bind" && path.IsAbs(m.Source) {
			workload.AddMount(b, containerNode, host, path.Clean(m.Source), m.Destination, m.RW)
		}
	}
}
