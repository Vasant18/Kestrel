package collector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const (
	maxReference     = 512
	maxVariables     = 1000
	maxImageWarnings = 20
	sourceLabel      = "org.opencontainers.image.source"
)

// reference is an image reference taken apart.
type reference struct {
	name   string // with the registry when one was written
	tag    string
	digest string // "sha256:...", or ""
}

var referencePattern = regexp.MustCompile(`^` +
	// registry with an optional port, when a path follows
	`((?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]{1,5})?/)?` +
	`[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)` +
	`(?::([A-Za-z0-9_][A-Za-z0-9._-]{0,127}))?` +
	`(?:@(sha256:[0-9a-f]{64}))?$`)

// parseReference accepts only the form of an image reference. What passes can
// not be read by Trivy as an option, a file or an address of another kind.
func parseReference(text string) (reference, bool) {
	m := referencePattern.FindStringSubmatch(text)
	// "sha256:abc..." alone is an image id, not the name "sha256" with a tag.
	if len(text) > maxReference || m == nil || m[1] == "sha256" {
		return reference{}, false
	}
	return reference{name: m[1], tag: m[2], digest: m[3]}, true
}

// target is what Trivy is given: by digest when there is one.
func (r reference) target() string {
	switch {
	case r.digest != "":
		return r.name + "@" + r.digest
	case r.tag != "":
		return r.name + ":" + r.tag
	}
	return r.name
}

// registry returns the host the image is pulled from, and repository the rest.
func (r reference) registry() string {
	host, _, ok := strings.Cut(r.name, "/")
	if ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		return registryHost(host)
	}
	return "docker.io"
}

func registryHost(host string) string {
	host = strings.ToLower(host)
	if host == "index.docker.io" || host == "registry-1.docker.io" {
		return "docker.io"
	}
	return host
}

// repository is the name in its full form, so that two ways of writing one
// compare equal.
func (r reference) repository() string {
	name := r.name
	if host, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		name = rest
	}
	if r.registry() == "docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return r.registry() + "/" + name
}

// metadataHost reports a registry name that is really a machine's own metadata
// service, which a workload could name to have Trivy ask it.
func metadataHost(host string) bool {
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return host == "metadata.google.internal" || host == "metadata"
}

// scannable returns the reference by digest of an image node that another
// collector found. An image known only by a tag may have been moved since.
func scannable(n model.Node) (reference, error) {
	text := model.String(n.Properties, model.PropImage)
	if text == "" {
		text = n.Label
	}
	ref, ok := parseReference(text)
	if !ok {
		return ref, errors.New("its reference is not one Trivy can be given")
	}
	if digest, found := strings.CutPrefix(n.ID, "image:"); found && imageID.MatchString(digest) {
		ref.digest = digest
	}
	if ref.digest == "" {
		return ref, errors.New("its digest is not known, so what runs can not be told from what the tag names now")
	}
	if metadataHost(ref.registry()) {
		return ref, errors.New("its registry is a metadata address")
	}
	ref.tag = ""
	return ref, nil
}

// images scans the image nodes of a cluster or cloud scan from their
// registries, once per image.
func (e *enrichment) images(ctx context.Context, images []model.Node) error {
	results := map[string]*imageScan{}
	var order []string
	refs := map[string]reference{}
	nodes := map[string][]model.Node{}
	var unknown []string
	for _, n := range images {
		ref, err := scannable(n)
		if err != nil {
			mark([]model.Node{n}, model.CVEScanFailed, err.Error())
			unknown = append(unknown, fmt.Sprintf("vulnerabilities of image %s are unknown: %s", short(n.Label, 200), err))
			continue
		}
		key := ref.target()
		if _, seen := refs[key]; !seen {
			order = append(order, key)
			refs[key] = ref
		}
		nodes[key] = append(nodes[key], n)
	}
	withheld := false
	for _, key := range order {
		ref := refs[key]
		env := environment(baseVariables, registryVariables, awsVariables)
		if login := environment(loginVariables); len(login) > 0 {
			if e.opts.RegistryHost != "" && registryHost(e.opts.RegistryHost) == ref.registry() {
				env = append(env, login...)
			} else {
				withheld = true
			}
		}
		results[key] = scanImage(ctx, e.run, env, []string{"--image-src", "remote"}, key)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	// One line for each image that could not be read, up to a limit.
	for _, key := range order {
		scan := results[key]
		who := "image " + short(key, 200)
		// The configuration was read even when no packages were found.
		for _, n := range nodes[key] {
			addImageFacts(e.b, n.ID, scan.report)
		}
		if scan.err != nil {
			mark(nodes[key], model.CVEScanFailed, scan.err.Error())
			unknown = append(unknown, fmt.Sprintf("vulnerabilities of %s are unknown: %s", who, scan.err))
			continue
		}
		e.record(nodes[key], who, "image", scan.packageResult, nil)
		for _, n := range nodes[key] {
			scan.facts(e.b, n.ID)
		}
	}
	if len(unknown) > maxImageWarnings {
		unknown = append(unknown[:maxImageWarnings], fmt.Sprintf("vulnerabilities of %d more images are unknown", len(unknown)-maxImageWarnings))
	}
	e.warnings = append(e.warnings, unknown...)
	if withheld {
		e.warnings = append(e.warnings, "TRIVY_USERNAME, TRIVY_PASSWORD and TRIVY_REGISTRY_TOKEN were not given to Trivy for images of other registries than the one named as theirs")
	}
	return nil
}

// imageScan is what Trivy said about one image of a registry.
type imageScan struct {
	packageResult
	report *report
	err    error
}

func scanImage(ctx context.Context, run *runner, env, source []string, target string) *imageScan {
	log := &trivyLog{}
	data, err := run.run(ctx, env, log, run.args("image", logged(source...), target)...)
	res, r, err := readPackages(data, err, log)
	return &imageScan{packageResult: res, report: r, err: err}
}

// addImageFacts sets what the image's own configuration says: its user, the
// variables that look like credentials and the repository it names.
func addImageFacts(b *model.Builder, id string, r *report) {
	if r == nil || r.Metadata.ImageConfig == nil || r.Metadata.ImageConfig.Config == nil {
		return
	}
	config := r.Metadata.ImageConfig.Config
	b.Set(id, model.PropUser, short(config.User, 200))
	b.Set(id, model.PropIsRoot, workload.IsRoot(config.User))
	if repo := model.CleanRepository(short(config.Labels[sourceLabel], 512)); repo != "" {
		b.Set(id, model.PropSourceRepo, repo)
	}
	env := config.Env[:min(len(config.Env), maxVariables)]
	workload.AddSecrets(b, id, id, env)
	for _, v := range classify.Variables(env) {
		b.Set(model.SecretNodeID(id, short(v.Name, 256)), model.PropProvider, model.SourceImage)
	}
}

// Image reads one image, by name.
type Image struct {
	text string
	ref  reference
	opts TrivyOptions
}

// NewImage takes a reference such as "registry.example.com/app:1.4" or one by
// digest.
func NewImage(ref string, opts TrivyOptions) (*Image, error) {
	parsed, ok := parseReference(ref)
	if !ok {
		return nil, fmt.Errorf("%q is not an image reference", short(ref, 200))
	}
	return &Image{text: ref, ref: parsed, opts: opts.filled()}, nil
}

// Scan reads the image from a container engine of this machine or else from its
// registry. A digest or a name is all there is to tell the image apart, so when
// neither Trivy nor the reference gives one there is no node.
func (i *Image) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	name := i.ref.name
	if i.ref.tag != "" {
		name += ":" + i.ref.tag
	} else if i.ref.digest != "" {
		name += "@" + i.ref.digest
	}
	source := model.Source{Kind: model.SourceImage, ID: name, Label: short(i.text, 200)}

	var scan *imageScan
	var warnings []string
	status, reason := model.CVEScanSkipped, ""
	if !i.opts.Skip {
		run, err := newRunner(i.opts)
		switch {
		case errors.Is(err, errNoTrivy):
			status, reason = model.CVEScanUnavailable, "Trivy was not found"
			warnings = append(warnings, missing(i.opts))
		case err != nil:
			return nil, err
		default:
			defer run.close()
			// The user named the image, so the login for its registry goes along.
			env := environment(baseVariables, dockerVariables, registryVariables, awsVariables, loginVariables)
			if i.opts.DockerHost != "" {
				env = append(env, "DOCKER_HOST="+i.opts.DockerHost)
			}
			scan = scanImage(ctx, run, env, nil, i.ref.target())
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}

	id := ""
	if digest := i.digest(scan); digest != "" {
		id = model.ImageNodeID(digest)
	} else if scan != nil && scan.report != nil && imageID.MatchString(scan.report.Metadata.ImageID) {
		id = model.LocalImageNodeID(scan.report.Metadata.ImageID)
	}
	b := model.NewBuilder()
	if id == "" {
		if scan != nil && scan.err != nil {
			return nil, fmt.Errorf("image %s: %w", short(i.text, 200), scan.err)
		}
		warnings = append(warnings, fmt.Sprintf("image %s was not read, and without its digest it can not be recorded", short(i.text, 200)))
		return b.Scan(source, at, warnings), nil
	}
	b.Add(model.Node{ID: id, Type: model.NodeImage, Label: short(i.text, 200), Properties: map[string]any{
		model.PropProvider:   model.SourceImage,
		model.PropNativeType: "container image",
		model.PropImage:      i.text,
	}})
	node, _ := b.Node(id)
	if scan != nil {
		addImageFacts(b, id, scan.report)
	}
	switch {
	case scan == nil:
		mark([]model.Node{node}, status, reason)
	case scan.err != nil:
		mark([]model.Node{node}, model.CVEScanFailed, scan.err.Error())
		warnings = append(warnings, fmt.Sprintf("vulnerabilities of %s are unknown: %s", source.Label, scan.err))
	default:
		if imageID.MatchString(scan.report.Metadata.ImageID) {
			b.Set(id, model.PropImageID, scan.report.Metadata.ImageID)
		}
		e := &enrichment{b: b}
		e.record([]model.Node{node}, source.Label, "image", scan.packageResult, nil)
		scan.facts(b, id)
		warnings = append(warnings, e.warnings...)
	}
	return b.Scan(source, at, warnings), nil
}

// digest is the manifest digest of the image: the one it was named by, or the
// one its registry knows it by.
func (i *Image) digest(scan *imageScan) string {
	if i.ref.digest != "" {
		return i.ref.digest
	}
	if scan == nil || scan.report == nil {
		return ""
	}
	for _, d := range scan.report.Metadata.RepoDigests {
		if ref, ok := parseReference(d); ok && ref.digest != "" && ref.repository() == i.ref.repository() {
			return ref.digest
		}
	}
	return ""
}
