package collector

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Trivy adds vulnerabilities to what another collector found: to Docker
// containers, to images and, when asked, to the disk copies of cloud machines.
type Trivy struct {
	source model.Collector
	opts   TrivyOptions
}

func NewTrivy(source model.Collector, opts TrivyOptions) *Trivy {
	return &Trivy{source: source, opts: opts.filled()}
}

// targets are the nodes of a scan that Trivy can say something about.
type targets struct {
	containers, images, machines []model.Node
}

func (t targets) all() []model.Node {
	var out []model.Node
	out = append(out, t.containers...)
	out = append(out, t.images...)
	return append(out, t.machines...)
}

// enrichment is one run of the wrapper.
type enrichment struct {
	*Trivy
	run      *runner
	b        *model.Builder
	warnings []string
}

func (t *Trivy) Scan(ctx context.Context) (*model.Scan, error) {
	found, err := t.source.Scan(ctx)
	if err != nil {
		return nil, err
	}
	e := &enrichment{Trivy: t, b: model.NewBuilder(), warnings: found.Warnings}
	for _, n := range found.Nodes {
		e.b.Add(n)
	}
	for _, edge := range found.Edges {
		e.b.Link(edge.From, edge.Type, edge.To, edge.Properties)
	}
	done := func() (*model.Scan, error) { return e.b.Scan(found.Source, found.TakenAt, e.warnings), nil }

	var todo targets
	for _, n := range e.b.Nodes() {
		switch {
		case model.Bool(n.Properties, model.PropStub):
		case n.Type == model.NodeContainer:
			todo.containers = append(todo.containers, n)
		case n.Type == model.NodeImage:
			todo.images = append(todo.images, n)
		}
	}
	if t.opts.Snapshots {
		todo.machines = e.diskMachines()
	}
	if len(todo.all()) == 0 {
		return done()
	}
	if t.opts.Skip {
		mark(todo.all(), model.CVEScanSkipped, "")
		return done()
	}
	e.run, err = newRunner(t.opts)
	if errors.Is(err, errNoTrivy) {
		mark(todo.all(), model.CVEScanUnavailable, "Trivy was not found")
		e.warnings = append(e.warnings, missing(t.opts))
		return done()
	}
	if err != nil {
		return nil, err
	}
	defer e.run.close()

	if err := e.containers(ctx, todo.containers); err != nil {
		return nil, err
	}
	if err := e.images(ctx, todo.images); err != nil {
		return nil, err
	}
	if err := e.disks(ctx, todo.machines); err != nil {
		return nil, err
	}
	return done()
}

// containers scans the image of each Docker container, once per image.
func (e *enrichment) containers(ctx context.Context, containers []model.Node) error {
	byImage := map[string][]model.Node{}
	var images []string
	for _, c := range containers {
		image := model.String(c.Properties, model.PropImageID)
		if _, seen := byImage[image]; !seen {
			images = append(images, image)
		}
		byImage[image] = append(byImage[image], c)
	}
	for _, image := range images {
		users := byImage[image]
		var names []string
		for _, c := range users {
			names = append(names, short(c.Label, 128))
		}
		res, err := e.dockerImage(ctx, image)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.record(users, strings.Join(names, ", "), "image", res, err)
	}
	return nil
}

func (e *enrichment) dockerImage(ctx context.Context, image string) (packageResult, error) {
	// Anything else could be read by Trivy as an option or another target.
	if !imageID.MatchString(image) {
		return packageResult{}, errors.New("Docker gave an unexpected image id")
	}
	env := environment(baseVariables, dockerVariables)
	if e.opts.DockerHost != "" {
		env = append(env, "DOCKER_HOST="+e.opts.DockerHost)
	}
	log := &trivyLog{}
	data, err := e.run.run(ctx, env, log, e.run.args("image", logged("--image-src", "docker"), image)...)
	res, _, err := readPackages(data, err, log)
	return res, err
}

// record puts the result of one target on the nodes that use it. who names
// them and what says what was read.
func (e *enrichment) record(nodes []model.Node, who, what string, res packageResult, err error) {
	switch {
	case err != nil:
		mark(nodes, model.CVEScanFailed, err.Error())
		e.warnings = append(e.warnings, fmt.Sprintf("vulnerabilities of %s are unknown: %s", who, err))
		return
	case res.unchecked != "" || res.partial != "":
		why := strings.Trim(res.unchecked+"; "+res.partial, "; ")
		mark(nodes, model.CVEScanFailed, why)
		e.warnings = append(e.warnings, fmt.Sprintf("vulnerabilities of %s are only partly known: %s", who, why))
	default:
		mark(nodes, model.CVEScanOK, "")
	}
	e.warnings = append(e.warnings, res.doubts(who, what)...)
	for _, n := range nodes {
		addVulnerabilities(e.b, n.ID, res.vulns)
	}
}

// doubts are the reasons a result that was read may still miss something.
func (p packageResult) doubts(who, what string) []string {
	var out []string
	if p.ended != "" {
		out = append(out, fmt.Sprintf("vulnerabilities of %s may be missing: %s is past end of life and its newer advisories are not published", who, p.ended))
	}
	if p.noSystem {
		out = append(out, fmt.Sprintf("vulnerabilities of %s may be missing: no operating system was recognised in the %s, so only its application packages were checked", who, what))
	}
	return out
}

// mark sets cve_scan. Properties of the nodes are shared with the builder.
func mark(nodes []model.Node, status, reason string) {
	for _, n := range nodes {
		n.Properties[model.PropCVEScan] = status
		if reason != "" {
			n.Properties[model.PropCVEScanError] = reason
		} else {
			delete(n.Properties, model.PropCVEScanError)
		}
	}
}
