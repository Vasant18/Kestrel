// Package workload holds the facts that are judged the same way for a Docker
// container and a Kubernetes or cloud workload.
package workload

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
)

const maxName = 256

var (
	sensitivePaths = []string{"/etc", "/proc", "/sys", "/root", "/boot", "/dev", "/run", "/var/run", "/var/lib/docker", "/var/lib/kubelet"}
	runtimeSockets = []string{"docker.sock", "containerd.sock", "crio.sock", "podman.sock"}
	harmlessFiles  = []string{"/etc/localtime", "/etc/timezone", "/etc/resolv.conf"}
)

// SensitiveReason says why a mounted host path is sensitive, or returns "".
func SensitiveReason(source string, readWrite bool) string {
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

// AddMount links a workload to a path of the machine it runs on. A path is
// sensitive when any mount of it is.
func AddMount(b *model.Builder, workloadNode, host, source, target string, readWrite bool) {
	id := model.HostPathNodeID(host, source)
	reason := SensitiveReason(source, readWrite)
	if _, known := b.Node(id); !known {
		b.Add(model.Node{ID: id, Type: model.NodeHostPath, Label: source, Properties: map[string]any{model.PropSensitive: false}})
	}
	edge := map[string]any{
		model.PropTarget:    target,
		model.PropReadWrite: readWrite,
		model.PropSensitive: reason != "",
	}
	if reason != "" {
		b.Set(id, model.PropSensitive, true)
		b.Set(id, model.PropReason, reason)
		edge[model.PropReason] = reason
	}
	b.Link(workloadNode, model.EdgeMounts, id, edge)
}

// AddSecrets links a resource to the variables that look like credentials.
// resource is the short container id, or the node id of anything else.
func AddSecrets(b *model.Builder, node, resource string, env []string) {
	for _, v := range classify.Variables(env) {
		name := model.Short(v.Name, maxName)
		id := model.SecretNodeID(resource, name)
		props := map[string]any{model.PropEnvName: name}
		if v.KeyID != "" {
			props[model.PropKeyID] = v.KeyID
		}
		b.Add(model.Node{ID: id, Type: model.NodeSecret, Label: name, Properties: props})
		b.Link(node, model.EdgeHasSecret, id, nil)
	}
}

// IsRoot reads a "user[:group]" setting. Empty means root.
func IsRoot(user string) bool {
	name, _, _ := strings.Cut(user, ":")
	if name == "" || name == "root" {
		return true
	}
	uid, err := strconv.Atoi(name)
	return err == nil && uid == 0
}

// Privileged reports settings that give a container control of its machine.
func Privileged(flag bool, added []string) bool {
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
