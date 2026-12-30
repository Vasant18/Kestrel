package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	defaultTrivyTimeout = 30 * time.Minute
	defaultMaxOutput    = 64 << 20
	maxStderr           = 4096
)

var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type TrivyOptions struct {
	Path       string        // program to run; "" means "trivy" from PATH
	Skip       bool          // do not look for vulnerabilities
	DockerHost string        // passed on as DOCKER_HOST when set
	Timeout    time.Duration // per image; 0 means 30 minutes
	MaxOutput  int           // bytes of output per image; 0 means 64 MiB
}

// Trivy adds the vulnerabilities of each container's image to what another
// collector found.
type Trivy struct {
	source   model.Collector
	opts     TrivyOptions
	warnings []string
}

func NewTrivy(source model.Collector, opts TrivyOptions) *Trivy {
	if opts.Path == "" {
		opts.Path = "trivy"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTrivyTimeout
	}
	if opts.MaxOutput <= 0 {
		opts.MaxOutput = defaultMaxOutput
	}
	return &Trivy{source: source, opts: opts}
}

// Warnings includes those of the wrapped collector.
func (t *Trivy) Warnings() []string { return clone(t.warnings) }

type vulnerability struct {
	ID           string `json:"VulnerabilityID"`
	Package      string `json:"PkgName"`
	Version      string `json:"InstalledVersion"`
	FixedVersion string `json:"FixedVersion"`
	Severity     string `json:"Severity"`
	Title        string `json:"Title"`
}

type imageResult struct {
	vulns []vulnerability
	// unchecked says which packages Trivy did not look at, and ended names an
	// operating system whose newer advisories are not published.
	unchecked, ended string
	// noSystem: what the image's own system packages hold is not known.
	noSystem bool
	err      error
}

func (t *Trivy) Collect(ctx context.Context) ([]model.Node, []model.Edge, error) {
	t.warnings = nil
	nodes, edges, sourceWarnings, err := Gather(ctx, t.source)
	if err != nil {
		return nil, nil, err
	}
	t.warnings = sourceWarnings

	s := newSet()
	for _, n := range nodes {
		s.add(n)
	}
	s.edges = edges

	var containers []model.Node
	for _, n := range s.nodes {
		if n.Type == model.NodeContainer {
			containers = append(containers, n)
		}
	}
	if len(containers) == 0 {
		return s.nodes, s.edges, nil
	}
	if t.opts.Skip {
		mark(containers, model.CVEScanSkipped, "")
		return s.nodes, s.edges, nil
	}
	program, err := exec.LookPath(t.opts.Path)
	if err == nil {
		// Trivy runs in another directory.
		program, err = filepath.Abs(program)
	}
	if err != nil {
		mark(containers, model.CVEScanUnavailable, "Trivy was not found")
		t.warnings = append(t.warnings, fmt.Sprintf("vulnerabilities were not checked: Trivy was not found (%s). Install Trivy and put it on PATH, or name it with --trivy; --skip-cve leaves them out on purpose.", short(t.opts.Path, 200)))
		return s.nodes, s.edges, nil
	}

	// Trivy reads ./trivy.yaml and ./.trivyignore, which can hide anything.
	dir, err := os.MkdirTemp("", "kestrel-trivy-")
	if err != nil {
		return nil, nil, fmt.Errorf("a directory for Trivy: %w", err)
	}
	defer os.RemoveAll(dir)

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
		res := t.scan(ctx, program, dir, image)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		var names []string
		for _, c := range users {
			names = append(names, short(c.Label, 128))
		}
		who := strings.Join(names, ", ")
		switch {
		case res.err != nil:
			mark(users, model.CVEScanFailed, res.err.Error())
			t.warnings = append(t.warnings, fmt.Sprintf("vulnerabilities of %s are unknown: %s", who, res.err))
			continue
		case res.unchecked != "":
			mark(users, model.CVEScanFailed, res.unchecked)
			t.warnings = append(t.warnings, fmt.Sprintf("vulnerabilities of %s are only partly known: %s", who, res.unchecked))
		default:
			mark(users, model.CVEScanOK, "")
		}
		if res.ended != "" {
			t.warnings = append(t.warnings, fmt.Sprintf("vulnerabilities of %s may be missing: %s is past end of life and its newer advisories are not published", who, res.ended))
		}
		if res.noSystem {
			t.warnings = append(t.warnings, fmt.Sprintf("vulnerabilities of %s may be missing: no operating system was recognised in the image, so only its application packages were checked", who))
		}
		for _, c := range users {
			addVulnerabilities(s, c.ID, res.vulns)
		}
	}
	return s.nodes, s.edges, nil
}

func mark(containers []model.Node, status, reason string) {
	for _, c := range containers {
		c.Properties[model.PropCVEScan] = status
		if reason != "" {
			c.Properties[model.PropCVEScanError] = reason
		}
	}
}

func addVulnerabilities(s *set, containerNode string, vulns []vulnerability) {
	seen := map[[3]string]bool{}
	for _, v := range vulns {
		key := [3]string{v.ID, v.Package, v.Version}
		if seen[key] {
			continue
		}
		seen[key] = true
		id := model.CVENodeID(v.ID)
		node := s.add(model.Node{ID: id, Type: model.NodeCVE, Label: v.ID, Properties: map[string]any{
			model.PropSeverity: v.Severity,
			model.PropTitle:    v.Title,
		}})
		if model.SeverityRank(v.Severity) > model.SeverityRank(model.String(node.Properties, model.PropSeverity)) {
			node.Properties[model.PropSeverity] = v.Severity
		}
		s.edges = append(s.edges, model.Edge{From: containerNode, To: id, Type: model.EdgeHasCVE, Properties: map[string]any{
			model.PropSeverity:     v.Severity,
			model.PropPackage:      v.Package,
			model.PropVersion:      v.Version,
			model.PropFixedVersion: v.FixedVersion,
		}})
	}
}

func (t *Trivy) scan(ctx context.Context, program, dir, image string) imageResult {
	// Anything else could be read by Trivy as an option or another target.
	if !imageID.MatchString(image) {
		return imageResult{err: errors.New("Docker gave an unexpected image id")}
	}
	ctx, cancel := context.WithTimeout(ctx, t.opts.Timeout)
	defer cancel()

	// Without --timeout Trivy gives up after 5 minutes, which includes the
	// database downloads of a first run. Both "disable" and "skip" flags are
	// needed to stop Trivy calling home.
	cmd := exec.CommandContext(ctx, program, "image", "--format", "json", "--quiet",
		"--scanners", "vuln", "--image-src", "docker",
		"--disable-telemetry", "--skip-version-check",
		"--timeout", t.opts.Timeout.String(), "--", image)
	stdout := &capped{max: t.opts.MaxOutput, stop: cancel}
	stderr := &tail{max: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = dir
	cmd.Env = trivyEnv(os.Environ())
	if t.opts.DockerHost != "" {
		cmd.Env = append(cmd.Env, "DOCKER_HOST="+t.opts.DockerHost)
	}

	err := cmd.Run()
	switch {
	case stdout.over:
		return imageResult{err: fmt.Errorf("Trivy's output is larger than %d bytes", t.opts.MaxOutput)}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return imageResult{err: fmt.Errorf("Trivy did not finish within %s", t.opts.Timeout)}
	case err != nil:
		lines := strings.Split(strings.TrimSpace(string(stderr.data)), "\n")
		return imageResult{err: fmt.Errorf("Trivy failed: %s: %s", err, cause(lines[len(lines)-1]))}
	}
	return parseTrivy(stdout.buf.Bytes())
}

// Where Trivy keeps and fetches its databases. Its other TRIVY_ variables can
// filter the report, so they are not passed on.
var trivyVariables = []string{"TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY"}

func trivyEnv(env []string) []string {
	var out []string
	for _, e := range env {
		name, value, _ := strings.Cut(e, "=")
		if name == "KESTREL_WEBHOOK" || strings.HasPrefix(name, "TRIVY_") && !slices.Contains(trivyVariables, name) {
			continue
		}
		if name == "TRIVY_CACHE_DIR" && value != "" {
			if abs, err := filepath.Abs(value); err == nil {
				e = name + "=" + abs
			}
		}
		out = append(out, e)
	}
	return out
}

// cause keeps both ends of a long error line: Trivy wraps its errors, so what
// went wrong is at the end.
func cause(line string) string {
	const head, end = 100, 300
	if r := []rune(line); len(r) > head+end {
		line = string(r[:head]) + " ... " + string(r[len(r)-end:])
	}
	return short(line, head+end+5)
}

func parseTrivy(data []byte) imageResult {
	var report struct {
		SchemaVersion int `json:"SchemaVersion"`
		Metadata      struct {
			OS *struct {
				Family string `json:"Family"`
				Name   string `json:"Name"`
				EOSL   bool   `json:"EOSL"`
			} `json:"OS"`
		} `json:"Metadata"`
		Results []struct {
			Class           string          `json:"Class"`
			Vulnerabilities []vulnerability `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &report); err != nil || report.SchemaVersion != 2 {
		return imageResult{err: errors.New("Trivy's output is not a report this version understands")}
	}
	// A supported image yields a result even when it has no vulnerabilities.
	if len(report.Results) == 0 {
		return imageResult{err: errors.New("Trivy found nothing it could check in the image")}
	}
	var res imageResult
	systemChecked := false
	for _, r := range report.Results {
		systemChecked = systemChecked || r.Class == "os-pkgs"
		for _, v := range r.Vulnerabilities {
			v.ID = short(v.ID, 64)
			if v.ID == "" {
				return imageResult{err: errors.New("Trivy reported a vulnerability without an id")}
			}
			switch s := strings.ToUpper(v.Severity); {
			case model.SeverityRank(s) > 0:
				v.Severity = s
			default:
				v.Severity = model.SeverityUnknown
			}
			v.Package = short(v.Package, 200)
			v.Version = short(v.Version, 100)
			v.FixedVersion = short(v.FixedVersion, 100)
			v.Title = short(v.Title, 200)
			res.vulns = append(res.vulns, v)
		}
	}
	if system := report.Metadata.OS; system != nil {
		name := short(system.Family+" "+system.Name, 100)
		if !systemChecked {
			res.unchecked = "the packages of its operating system (" + name + ") were not checked"
		}
		if system.EOSL {
			res.ended = name
		}
	} else {
		res.noSystem = true
	}
	return res
}

// capped keeps at most max bytes and calls stop when there are more.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
	stop func()
}

func (c *capped) Write(p []byte) (int, error) {
	if c.over || c.buf.Len()+len(p) > c.max {
		c.over = true
		c.stop()
		return 0, errors.New("output limit reached")
	}
	return c.buf.Write(p)
}

// tail keeps the last max bytes.
type tail struct {
	data []byte
	max  int
}

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if len(t.data) > t.max {
		t.data = t.data[len(t.data)-t.max:]
	}
	return len(p), nil
}
