package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const machineIDFile = "/etc/machine-id"

// hostID returns an id for the machine a file names, or "" when there is none.
func hostID(file string) string {
	data, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	return machineHash(string(data))
}

// machineHash hashes the content of a machine-id file. The id itself is
// confidential (see machine-id(5)).
func machineHash(content string) string {
	text := strings.TrimSpace(content)
	if text == "" || text == "uninitialized" {
		return ""
	}
	return hashID(text)
}

func hashID(s string) string {
	sum := sha256.Sum256([]byte("kestrel host " + s))
	return hex.EncodeToString(sum[:8])
}

func hostSource(kind, id, name string) model.Source {
	label := short(name, 128)
	if label == "" {
		label = id
	}
	return model.Source{Kind: kind, ID: id, Label: label}
}

// machineNodeID is the same for a Docker scan and a host scan of one machine.
func machineNodeID(host string) string {
	return model.ResourceID(model.NodeMachine, model.SourceHost, host)
}

// addMachine adds the machine Docker runs on. Its files are not read, so it says
// "docker" and the rules for hosts leave it alone; a host scan of the same
// machine says "host" and wins.
func addMachine(b *model.Builder, host model.Source) {
	b.Add(model.Node{ID: machineNodeID(host.ID), Type: model.NodeMachine, Label: host.Label, Properties: map[string]any{
		model.PropProvider: model.SourceDocker,
		model.PropRunning:  true,
	}})
}

// HostOptions says which machine to read.
type HostOptions struct {
	Root  string // the file system of the machine; "" means "/"
	Trivy TrivyOptions
}

// Host reads the packages of a machine and a few of its settings.
type Host struct {
	root string
	opts TrivyOptions
}

func NewHost(o HostOptions) (*Host, error) {
	if o.Root == "" {
		o.Root = "/"
	}
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return nil, fmt.Errorf("host: %w", err)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("host: %s is not a directory", short(o.Root, 200))
	}
	return &Host{root: root, opts: o.Trivy.filled()}, nil
}

// The file systems of containers on the machine are not the machine's.
var notTheMachine = []string{
	"var/lib/docker", "var/lib/containerd", "var/lib/containers", "var/lib/kubelet",
	"var/lib/rancher", "run/containerd", "run/docker",
}

func (h *Host) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	root, err := os.OpenRoot(h.root)
	if err != nil {
		return nil, fmt.Errorf("host: %w", err)
	}
	defer root.Close()
	f := rootFiles{root}

	system := osRelease(f)
	if system == "" {
		return nil, fmt.Errorf("host: %s does not hold a Linux system: it has no readable os-release file", short(h.root, 200))
	}
	live := h.root == "/"
	name := f.line("etc/hostname")
	if name == "" && live {
		name, _ = os.Hostname()
	}
	var warnings []string
	id := machineHash(f.line("etc/machine-id"))
	if id == "" {
		id = machineHash(f.line("var/lib/dbus/machine-id"))
	}
	if id == "" {
		if name == "" {
			return nil, errors.New("host: the system has neither a machine id nor a name to tell it from others")
		}
		id = hashID("name " + name)
		warnings = append(warnings, "the system has no machine id, so it is told from others by its name alone")
	}
	source := hostSource(model.SourceHost, id, name)

	props := map[string]any{
		model.PropProvider:    model.SourceHost,
		model.PropHostScanned: true,
		model.PropOS:          system,
	}
	if live {
		props[model.PropRunning] = true
	}
	if instance := instanceID(f); instance != "" {
		props[model.PropInstanceID] = instance
	}
	facts, unknown := readHostFacts(f)
	maps.Copy(props, facts)
	warnings = append(warnings, unknown...)

	b := model.NewBuilder()
	// The kernel's own file systems hold no software, and Trivy skips them.
	closed, err := unreadableDirectories(ctx, f, append([]string{"proc", "sys", "dev"}, notTheMachine...))
	if err != nil {
		return nil, err
	}
	if closed.count > 0 {
		warnings = append(warnings, fmt.Sprintf("directories that could not be read, so software in them was not checked: %d (%s)", closed.count, strings.Join(closed.names, ", ")))
	}
	if closed.cut {
		warnings = append(warnings, fmt.Sprintf("the machine has more than %d directories, or ones nested more than %d deep, so it is not known whether all could be read", maxDirectories, maxWalkDepth))
	}

	node := machineNodeID(id)
	b.Add(model.Node{ID: node, Type: model.NodeMachine, Label: source.Label, Properties: props})
	more, err := h.packages(ctx, b, node)
	if err != nil {
		return nil, err
	}
	return b.Scan(source, at, append(warnings, more...)), nil
}

// packages scans the installed software of the machine.
func (h *Host) packages(ctx context.Context, b *model.Builder, id string) ([]string, error) {
	node, _ := b.Node(id)
	nodes := []model.Node{node}
	if h.opts.Skip {
		mark(nodes, model.CVEScanSkipped, "")
		return nil, nil
	}
	run, err := newRunner(h.opts)
	if errors.Is(err, errNoTrivy) {
		mark(nodes, model.CVEScanUnavailable, "Trivy was not found")
		return []string{missing(h.opts)}, nil
	}
	if err != nil {
		return nil, err
	}
	defer run.close()

	own := logged()
	for _, dir := range notTheMachine {
		own = append(own, "--skip-dirs", listValue(filepath.Join(h.root, dir)))
	}
	log := &trivyLog{}
	data, err := run.run(ctx, environment(baseVariables), log, run.args("rootfs", own, h.root)...)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	res, _, err := readPackages(data, err, log)
	e := &enrichment{b: b}
	e.record(nodes, "this machine", "file system", res, err)
	if err == nil {
		res.facts(b, id)
	}
	return e.warnings, nil
}

// listValue quotes a path for a flag that takes a comma-separated list.
func listValue(s string) string {
	if !strings.ContainsAny(s, `,"`) {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// osRelease returns "debian 12" from the file that names the system.
func osRelease(f rootFiles) string {
	for _, name := range []string{"etc/os-release", "usr/lib/os-release"} {
		data, err := f.read(name, maxHostFile)
		if err != nil {
			continue
		}
		values := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				values[key] = strings.Trim(value, `"'`)
			}
		}
		if values["ID"] != "" {
			return short(strings.TrimSpace(values["ID"]+" "+values["VERSION_ID"]), 100)
		}
	}
	return ""
}
