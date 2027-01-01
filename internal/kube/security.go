package kube

import (
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

// The levels of the Pod Security Standards.
const (
	levelPrivileged = "privileged"
	levelBaseline   = "baseline"
	levelRestricted = "restricted"
)

// Values of the seccomp property besides the types of a profile.
const (
	seccompDefault    = "RuntimeDefault"
	seccompLocalhost  = "Localhost"
	seccompUnset      = "unset"
	seccompUnconfined = "Unconfined"
)

var seccompRank = map[string]int{seccompDefault: 1, seccompLocalhost: 2, seccompUnset: 3, seccompUnconfined: 4}

var (
	baselineCapabilities = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
		"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
	restrictedVolumes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}
	selinuxTypes      = []string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}
	safeSysctls       = []string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
		"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time",
		"net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes", "net.ipv4.tcp_rmem",
		"net.ipv4.tcp_wmem", "net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat"}
)

// spec is one pod specification of a workload, with the annotations beside it.
type spec struct {
	pod  *podSpec
	meta *meta
}

// facts is what the settings of a workload add up to. A weakness holds when any
// container of any of its specifications has it, a protection when all do.
type facts struct {
	containers, running int // all containers, and those that are meant to keep running

	hostNetwork, hostPID, hostIPC, privileged, hostPath, escalation bool
	unsafeCaps, netRaw, appArmorOff, selinux, procMount, sysctls    bool
	hostProcess, probeHost, secretEnv, windows, linux               bool

	root, maybeRoot                                    bool // some container is root; some may be
	notNonRoot, notDropAll, notReadOnly                bool
	noCPU, noMemory, noRequests, noLive, noReady       bool
	restrictedBroken                                   bool
	seccomp                                            string
	added, images, hostPorts, containerPorts, audience map[string]bool
	mutableTag, unpinned                               bool
	env                                                map[string]bool // "NAME=value", never kept
	// items names, for each property, what makes it wrong. A change that adds
	// one adds to what was there, though a rule already found something.
	items map[string]map[string]bool
}

// offend records a thing that counts against a property.
func (f *facts) offend(property, thing string) {
	if f.items[property] == nil {
		f.items[property] = map[string]bool{}
	}
	f.items[property][model.Short(thing, 1000)] = true
}

func newFacts() *facts {
	return &facts{
		seccomp: seccompDefault, added: map[string]bool{}, images: map[string]bool{},
		hostPorts: map[string]bool{}, containerPorts: map[string]bool{}, audience: map[string]bool{}, env: map[string]bool{},
		items: map[string]map[string]bool{},
	}
}

func isTrue(b *bool) bool { return b != nil && *b }

func first[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

func capability(c string) string { return strings.TrimPrefix(strings.ToUpper(c), "CAP_") }

func protocol(p string) string {
	if p == "" {
		return "tcp"
	}
	return strings.ToLower(model.Short(p, 8))
}

// add judges one specification. batch says it runs to completion, so probes do
// not apply to it.
func (f *facts) add(s spec, batch bool) {
	p := s.pod
	shared := p.Security
	if shared == nil {
		shared = &security{}
	}
	windows := p.OS != nil && p.OS.Name == "windows" || p.NodeSelector["kubernetes.io/os"] == "windows"
	f.windows = f.windows || windows
	f.linux = f.linux || !windows
	f.hostNetwork = f.hostNetwork || p.HostNetwork
	f.hostPID = f.hostPID || p.HostPID
	f.hostIPC = f.hostIPC || p.HostIPC
	f.selinux = f.selinux || customSELinux(shared)
	f.hostProcess = f.hostProcess || shared.Windows != nil && isTrue(shared.Windows.HostProcess)
	for _, c := range shared.Sysctls {
		if !slices.Contains(safeSysctls, c.Name) {
			f.sysctls = true
			f.offend(model.PropKubeUnsafeSysctls, c.Name)
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != "" {
			f.hostPath = true
			f.offend(model.PropKubeHostPath, v.HostPath)
		}
		for _, kind := range v.sources {
			f.restrictedBroken = f.restrictedBroken || !slices.Contains(restrictedVolumes, kind)
		}
		for _, a := range v.audiences {
			f.audience[a] = true
		}
	}
	for _, c := range p.Containers {
		f.container(c, shared, s.meta, windows)
		f.longRunning(c, batch)
	}
	for _, c := range p.Init {
		f.container(c, shared, s.meta, windows)
		if c.RestartPolicy == "Always" {
			f.longRunning(c, true) // a sidecar needs limits, and no probes are asked of it
		}
	}
	for _, c := range p.Ephemeral {
		f.container(c, shared, s.meta, windows)
	}
	// A setting of the pod gives every container the same.
	for _, list := range [][]container{p.Containers, p.Init, p.Ephemeral} {
		for _, c := range list {
			for property, on := range map[string]bool{
				model.PropHostNetwork: p.HostNetwork, model.PropHostPID: p.HostPID, model.PropKubeHostIPC: p.HostIPC,
			} {
				if on {
					f.offend(property, identity(c))
				}
			}
		}
	}
}

// identity tells the containers of a pod apart. Another image in one is another
// thing that gets what the container is given.
func identity(c container) string { return c.Name + " " + c.Image }

// longRunning judges what only matters for a container that keeps running.
func (f *facts) longRunning(c container, noProbes bool) {
	f.running++
	_, cpu := c.Resources.Limits["cpu"]
	_, memory := c.Resources.Limits["memory"]
	for property, missing := range map[string]bool{
		model.PropKubeCPULimit: !cpu, model.PropKubeMemoryLimit: !memory,
		model.PropKubeLivenessProbe: !noProbes && c.Liveness == nil, model.PropKubeReadinessProbe: !noProbes && c.Readiness == nil,
	} {
		if missing {
			f.offend(property, c.Name)
		}
	}
	f.noCPU = f.noCPU || !cpu
	f.noMemory = f.noMemory || !memory
	// A limit without a request is used as the request.
	_, cpuRequest := c.Resources.Requests["cpu"]
	_, memoryRequest := c.Resources.Requests["memory"]
	f.noRequests = f.noRequests || !(cpu || cpuRequest) || !(memory || memoryRequest)
	if !noProbes {
		f.noLive = f.noLive || c.Liveness == nil
		f.noReady = f.noReady || c.Readiness == nil
	}
}

func customSELinux(s *security) bool {
	return s.SELinux != nil && (!slices.Contains(selinuxTypes, s.SELinux.Type) || s.SELinux.User != "" || s.SELinux.Role != "")
}

// container judges the settings of one container against those of its pod.
func (f *facts) container(c container, shared *security, m *meta, windows bool) {
	f.containers++
	own := c.Security
	if own == nil {
		own = &security{}
	}
	var add, drop []string
	if own.Capabilities != nil {
		for _, v := range own.Capabilities.Add {
			add = append(add, capability(v))
		}
		for _, v := range own.Capabilities.Drop {
			drop = append(drop, capability(v))
		}
	}
	privileged := workload.Privileged(isTrue(own.Privileged), add)
	f.privileged = f.privileged || privileged
	who := identity(c)
	if privileged {
		f.offend(model.PropPrivileged, who)
	}
	for _, v := range add {
		f.added[model.Short(v, 64)] = true
		f.offend(model.PropKubeAddedCaps, who+" "+v)
		if !slices.Contains(baselineCapabilities, v) {
			f.unsafeCaps = true
			f.offend(model.PropKubeUnsafeCaps, who+" "+v)
		}
		f.restrictedBroken = f.restrictedBroken || !windows && v != "NET_BIND_SERVICE"
	}

	// Who it runs as. Without a user and without a demand for one that is not
	// root, the image decides, and that is not known here.
	user := first(own.RunAsUser, shared.RunAsUser)
	nonRoot := first(own.RunAsNonRoot, shared.RunAsNonRoot)
	switch {
	case user != nil && *user == 0:
		f.root, f.notNonRoot = true, true
		f.offend(model.PropIsRoot, who)
		f.offend(model.PropKubeNonRoot, who)
	case user != nil:
	case isTrue(nonRoot):
	default:
		f.maybeRoot, f.notNonRoot = true, true
		f.offend(model.PropKubeNonRoot, who)
	}
	f.restrictedBroken = f.restrictedBroken || user != nil && *user == 0 || !isTrue(nonRoot) && !windows

	if !windows {
		escalation := own.Escalation == nil || *own.Escalation || privileged
		f.escalation = f.escalation || escalation
		all := slices.Contains(drop, "ALL")
		f.notDropAll = f.notDropAll || !all || privileged
		raw := privileged || slices.Contains(add, "NET_RAW") || slices.Contains(add, "ALL") ||
			!all && !slices.Contains(drop, "NET_RAW")
		f.netRaw = f.netRaw || raw
		for property, on := range map[string]bool{
			model.PropKubeEscalation: escalation, model.PropKubeDropsAllCaps: !all || privileged, model.PropKubeNetRaw: raw,
		} {
			if on {
				f.offend(property, who)
			}
		}

		kind := seccompUnset
		if p := first(own.Seccomp, shared.Seccomp); p != nil {
			kind = p.Type
		}
		if _, known := seccompRank[kind]; !known || privileged {
			kind = seccompUnconfined // a privileged container is not filtered
		}
		if kind == seccompUnset || kind == seccompUnconfined {
			f.offend(model.PropKubeSeccomp, who+" "+kind)
		}
		if seccompRank[kind] > seccompRank[f.seccomp] {
			f.seccomp = kind
		}
		f.restrictedBroken = f.restrictedBroken || escalation || !all || kind != seccompDefault && kind != seccompLocalhost
	}

	appArmorOff := false
	switch p := first(own.AppArmor, shared.AppArmor); {
	case p != nil:
		appArmorOff = p.Type == seccompUnconfined
	case m != nil:
		appArmorOff = m.Annotations[appArmorAnnotation+c.Name] == "unconfined"
	}
	procMount := own.ProcMount != nil && *own.ProcMount != "" && *own.ProcMount != "Default"
	hostProcess := own.Windows != nil && isTrue(own.Windows.HostProcess) ||
		shared.Windows != nil && isTrue(shared.Windows.HostProcess)
	f.appArmorOff = f.appArmorOff || appArmorOff
	f.selinux = f.selinux || customSELinux(own)
	f.procMount = f.procMount || procMount
	f.hostProcess = f.hostProcess || hostProcess
	f.notReadOnly = f.notReadOnly || !isTrue(own.ReadOnlyRoot)
	for property, on := range map[string]bool{
		model.PropKubeAppArmorOff: appArmorOff, model.PropKubeSELinuxCustom: customSELinux(own) || customSELinux(shared),
		model.PropKubeProcUnmasked: procMount, model.PropKubeHostProcess: hostProcess, model.PropPrivileged: hostProcess,
		model.PropKubeReadOnlyRoot: !isTrue(own.ReadOnlyRoot),
	} {
		if on {
			f.offend(property, who)
		}
	}

	probes := []*probe{c.Liveness, c.Readiness, c.Startup}
	if c.Lifecycle != nil {
		probes = append(probes, c.Lifecycle.PostStart, c.Lifecycle.PreStop)
	}
	for _, p := range probes {
		if p == nil {
			continue
		}
		for _, to := range []string{hostOf(p.HTTP), hostOf(p.TCP)} {
			if to != "" {
				f.probeHost = true
				f.offend(model.PropKubeProbeHost, who+" "+to)
			}
		}
	}

	for _, p := range c.Ports {
		if p.Host > 0 && p.Host < 65536 {
			port := protocol(p.Protocol) + "/" + strconv.Itoa(p.Host)
			f.hostPorts[port] = true
			f.offend(model.PropKubeHostPorts, c.Name+" "+port)
		}
		if p.Container > 0 && p.Container < 65536 {
			f.containerPorts[protocol(p.Protocol)+"/"+strconv.Itoa(p.Container)] = true
		}
	}
	if c.Image != "" {
		image := model.Short(c.Image, 500)
		f.images[image] = true
		tag, digest := imageTag(image)
		if digest == "" {
			f.unpinned = true
			f.offend(model.PropKubeUnpinned, who)
			if tag == "" || tag == "latest" {
				f.mutableTag = true
				f.offend(model.PropKubeMutableTag, who)
			}
		}
	}
	for _, e := range c.Env {
		if e.From != nil && e.From.Secret != nil {
			f.secretEnv = true
			f.offend(model.PropKubeSecretEnv, c.Name+" "+e.Name)
		}
		if e.From == nil && e.Value != "" && !strings.Contains(e.Name, "=") {
			f.env[e.Name+"="+e.Value] = true
			// By name only: a value is never part of anything that is kept.
			if len(classify.Variables([]string{e.Name + "=" + e.Value})) > 0 {
				f.offend(model.PropKubeLiteralSecret, c.Name+" "+e.Name)
			}
		}
	}
	for i, e := range c.EnvFrom {
		if e.Secret != nil {
			f.secretEnv = true
			f.offend(model.PropKubeSecretEnv, c.Name+" envFrom "+strconv.Itoa(i))
		}
	}
}

// probeTarget is what a probe or a hook connects to.
type probeTarget interface{ *httpGet | *tcpSocket }

func hostOf[T probeTarget](target T) string {
	switch t := any(target).(type) {
	case *httpGet:
		if t != nil {
			return t.Host
		}
	case *tcpSocket:
		if t != nil {
			return t.Host
		}
	}
	return ""
}

// imageTag splits a reference into its tag and its digest.
func imageTag(reference string) (tag, digest string) {
	reference, digest, _ = strings.Cut(reference, "@")
	last := reference[strings.LastIndexByte(reference, '/')+1:]
	_, tag, _ = strings.Cut(last, ":")
	return tag, digest
}

func (f *facts) level() string {
	baseline := !(f.hostProcess || f.hostNetwork || f.hostPID || f.hostIPC || f.privileged || f.unsafeCaps || f.hostPath ||
		len(f.hostPorts) > 0 || f.probeHost || f.appArmorOff || f.selinux || f.procMount || f.sysctls ||
		f.seccomp == seccompUnconfined)
	switch {
	case !baseline:
		return levelPrivileged
	case f.restrictedBroken:
		return levelBaseline
	}
	return levelRestricted
}

// sorted returns the members of a set. An empty one is an empty list and not nil,
// which would be stored as null and read back as unknown.
func sorted(set map[string]bool) []string {
	return slices.AppendSeq(make([]string, 0, len(set)), slices.Values(slices.Sorted(maps.Keys(set))))
}

// properties writes the facts about the settings. A property that needs a
// container is left out when there is none.
func (f *facts) properties(props map[string]any, batch bool) {
	if f.containers == 0 {
		return
	}
	props[model.PropHostNetwork] = f.hostNetwork
	props[model.PropHostPID] = f.hostPID
	props[model.PropKubeHostIPC] = f.hostIPC
	props[model.PropPrivileged] = f.privileged || f.hostProcess
	switch {
	case f.root:
		props[model.PropIsRoot] = true
	case !f.maybeRoot:
		props[model.PropIsRoot] = false
	}
	props[model.PropKubeNonRoot] = !f.notNonRoot
	props[model.PropKubeHostPath] = f.hostPath
	props[model.PropKubeHostPorts] = sorted(f.hostPorts)
	props[model.PropKubeAddedCaps] = sorted(f.added)
	props[model.PropKubeUnsafeCaps] = f.unsafeCaps
	props[model.PropKubeReadOnlyRoot] = !f.notReadOnly
	props[model.PropKubeSELinuxCustom] = f.selinux
	props[model.PropKubeProcUnmasked] = f.procMount
	props[model.PropKubeUnsafeSysctls] = f.sysctls
	props[model.PropKubeHostProcess] = f.hostProcess
	props[model.PropKubeProbeHost] = f.probeHost
	props[model.PropKubeAppArmorOff] = f.appArmorOff
	props[model.PropKubeSecretEnv] = f.secretEnv
	props[model.PropKubeWindows] = f.windows
	// These settings do not exist on Windows.
	if f.linux {
		props[model.PropKubeEscalation] = f.escalation
		props[model.PropKubeDropsAllCaps] = !f.notDropAll
		props[model.PropKubeNetRaw] = f.netRaw
		props[model.PropKubeSeccomp] = f.seccomp
	}
	props[model.PropKubePodSecurity] = f.level()
	props[model.PropKubeBatch] = batch
	if f.running > 0 {
		props[model.PropKubeCPULimit] = !f.noCPU
		props[model.PropKubeMemoryLimit] = !f.noMemory
		props[model.PropKubeRequests] = !f.noRequests
		if !batch {
			props[model.PropKubeLivenessProbe] = !f.noLive
			props[model.PropKubeReadinessProbe] = !f.noReady
		}
	}
	props[model.PropImages] = sorted(f.images)
	props[model.PropKubeMutableTag] = f.mutableTag
	props[model.PropKubeUnpinned] = f.unpinned
}

// addSecrets links a workload to the variables that look like credentials. The
// same variable in two containers is one.
func (f *facts) addSecrets(b *model.Builder, node string) {
	found := model.NewBuilder()
	workload.AddSecrets(found, node, node, sorted(f.env))
	for _, n := range found.Nodes() {
		b.Add(n)
	}
	linked := map[string]bool{}
	for _, e := range found.Edges() {
		if !linked[e.To] {
			linked[e.To] = true
			b.Link(e.From, e.Type, e.To, e.Properties)
		}
	}
}

// claimName returns the volume claim behind a volume, or "". A generic ephemeral
// volume has a claim named after the pod and the volume.
func claimName(s spec, v volume) string {
	if v.Claim == "" && s.meta != nil && s.meta.Name != "" && slices.Contains(v.sources, "ephemeral") {
		return s.meta.Name + "-" + v.Name
	}
	return v.Claim
}

// claimed reports the volume claims of the specifications: whether there is one,
// and whether one is a directory of a node.
func claimed(specs []spec, claims map[string]string) (any, directory bool) {
	for _, s := range specs {
		for _, v := range s.pod.Volumes {
			if v.Claim != "" || slices.Contains(v.sources, "ephemeral") {
				any, directory = true, directory || claims[claimName(s, v)] != ""
			}
		}
	}
	return any, directory
}

// hostMount is a directory of a node that a volume of the workload opens.
type hostMount struct {
	source, target string
	write          bool
	by             []string // the containers that mount it
}

// hostMounts returns the directories of the node the containers mount. claims
// gives the directory behind a volume claim of the namespace.
func hostMounts(specs []spec, claims map[string]string) []hostMount {
	writes := map[[2]string]bool{}
	by := map[[2]string]map[string]bool{}
	for _, s := range specs {
		directories := map[string]string{}
		for _, v := range s.pod.Volumes {
			if v.HostPath != "" {
				directories[v.Name] = v.HostPath
			} else if dir := claims[claimName(s, v)]; dir != "" {
				directories[v.Name] = dir
			}
		}
		for _, list := range [][]container{s.pod.Containers, s.pod.Init, s.pod.Ephemeral} {
			for _, c := range list {
				for _, m := range c.Mounts {
					dir, ok := directories[m.Name]
					if !ok || !path.IsAbs(dir) {
						continue
					}
					source := path.Join(path.Clean(dir), path.Clean("/"+m.SubPath))
					k := [2]string{model.Short(source, 500), model.Short(m.Path, 500)}
					writes[k] = writes[k] || !m.ReadOnly
					if by[k] == nil {
						by[k] = map[string]bool{}
					}
					by[k][identity(c)] = true
				}
			}
		}
	}
	out := make([]hostMount, 0, len(writes))
	for k, write := range writes {
		out = append(out, hostMount{source: k[0], target: k[1], write: write, by: sorted(by[k])})
	}
	slices.SortFunc(out, func(a, b hostMount) int {
		return strings.Compare(a.source+"\x00"+a.target, b.source+"\x00"+b.target)
	})
	return out
}
