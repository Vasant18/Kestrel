package collector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// fixed is a collector that found what it is given.
type fixed struct{ nodes []model.Node }

func (f fixed) Scan(context.Context) (*model.Scan, error) {
	nodes := make([]model.Node, len(f.nodes))
	for i, n := range f.nodes {
		props := map[string]any{}
		for k, v := range n.Properties {
			props[k] = v
		}
		n.Properties = props
		nodes[i] = n
	}
	return &model.Scan{Source: model.Source{Kind: model.SourceKubernetes, ID: "c"}, Nodes: nodes}, nil
}

func imageNode(digestByte byte, reference string) model.Node {
	return model.Node{ID: model.ImageNodeID("sha256:" + hexID(digestByte)), Type: model.NodeImage, Label: reference,
		Properties: map[string]any{model.PropImage: reference}}
}

// emptyHome keeps every test away from the logins of whoever runs it.
func emptyHome(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", "")
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		for _, prefix := range []string{"TRIVY_", "AWS_", "AZURE_", "GOOGLE_", "DOCKER_", "KUBE", "GITHUB_", "GITLAB_"} {
			if strings.HasPrefix(name, prefix) {
				t.Setenv(name, "")
				os.Unsetenv(name)
			}
		}
	}
}

// recording is a fake Trivy that also writes down its environment and where it
// ran, one file for each run.
func recording(t *testing.T, body string) (program, calls, envs string) {
	t.Helper()
	envs = t.TempDir()
	program, calls = fakeTrivy(t, "env > '"+envs+"'/env.$$; "+body)
	return program, calls, envs
}

func environments(t *testing.T, dir string) [][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "env.*"))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, f := range files {
		out = append(out, lines(t, f))
	}
	return out
}

func value(env []string, name string) (string, bool) {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, name+"="); ok {
			return v, true
		}
	}
	return "", false
}

func TestParseReference(t *testing.T) {
	digest := "sha256:" + hexID('a')
	tests := []struct {
		text, target, registry, repository string
	}{
		{"nginx", "nginx", "docker.io", "docker.io/library/nginx"},
		{"nginx:1.18", "nginx:1.18", "docker.io", "docker.io/library/nginx"},
		{"index.docker.io/library/nginx:1.18", "index.docker.io/library/nginx:1.18", "docker.io", "docker.io/library/nginx"},
		{"acme/app@" + digest, "acme/app@" + digest, "docker.io", "docker.io/acme/app"},
		{"registry.example.com:5000/a/b_c/d-e:v1.2", "registry.example.com:5000/a/b_c/d-e:v1.2", "registry.example.com:5000", "registry.example.com:5000/a/b_c/d-e"},
		{"111122223333.dkr.ecr.us-east-1.amazonaws.com/app:1@" + digest, "111122223333.dkr.ecr.us-east-1.amazonaws.com/app@" + digest, "111122223333.dkr.ecr.us-east-1.amazonaws.com", "111122223333.dkr.ecr.us-east-1.amazonaws.com/app"},
		{"localhost/app", "localhost/app", "localhost", "localhost/app"},
	}
	for _, tt := range tests {
		ref, ok := parseReference(tt.text)
		if !ok || ref.target() != tt.target || ref.registry() != tt.registry || ref.repository() != tt.repository {
			t.Errorf("%q: %v %q %q %q", tt.text, ok, ref.target(), ref.registry(), ref.repository())
		}
	}
	for _, bad := range []string{
		"", "-h", "--config=x", "-nginx", "nginx -q", "nginx\n--insecure", "/etc/passwd", "./app", "../app",
		"file:///etc", "https://example.com/app", "docker-archive:/tmp/x.tar", "a//b", "App:1", "app@sha256:abc",
		"app@md5:" + hexID('a'), digest, "sha256:" + hexID('a') + "x", "user:pw@registry.example.com/app",
		"app:" + strings.Repeat("t", 200), strings.Repeat("a", 600),
	} {
		if ref, ok := parseReference(bad); ok {
			t.Errorf("%q was accepted as %+v", bad, ref)
		}
		if _, err := NewImage(bad, TrivyOptions{}); err == nil {
			t.Errorf("NewImage accepted %q", bad)
		}
	}
}

func TestTrivyScansImageNodes(t *testing.T) {
	emptyHome(t)
	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_image_config.json")+"'")
	one := "registry.example.com/app:1.4"
	source := fixed{[]model.Node{
		imageNode('a', one),
		imageNode('b', "registry.example.com/other@sha256:"+hexID('b')),
		// Named by a policy, not read: left alone.
		{ID: model.ImageNodeID("sha256:" + hexID('c')), Type: model.NodeImage, Label: "x", Properties: map[string]any{model.PropStub: true}},
	}}
	got, err := NewTrivy(source, TrivyOptions{Path: program}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prefix := "image --format json --debug --no-progress --scanners vuln --image-src remote --disable-telemetry --skip-version-check --timeout 30m0s -- "
	want := []string{
		prefix + "registry.example.com/app@sha256:" + hexID('a'),
		prefix + "registry.example.com/other@sha256:" + hexID('b'),
	}
	if c := lines(t, calls); !slices.Equal(c, want) {
		t.Errorf("calls = %q, want %q", c, want)
	}
	id := model.ImageNodeID("sha256:" + hexID('a'))
	p := node(t, got.Nodes, id).Properties
	for name, v := range map[string]any{
		model.PropCVEScan: model.CVEScanOK, model.PropUser: "1000:1000", model.PropIsRoot: false,
		model.PropSourceRepo: "github.com/acme/app", model.PropOS: "alpine 3.18.12", model.PropEndOfLife: true,
	} {
		if p[name] != v {
			t.Errorf("%s = %v, want %v", name, p[name], v)
		}
	}
	secrets := edgesFrom(got.Edges, id, model.EdgeHasSecret)
	if len(secrets) != 2 {
		t.Fatalf("secrets = %+v", secrets)
	}
	key := node(t, got.Nodes, model.SecretNodeID(id, "AWS_ACCESS_KEY_ID"))
	if key.Properties[model.PropKeyID] != "AKIAIOSFODNN7EXAMPLE" || key.Properties[model.PropProvider] != model.SourceImage {
		t.Errorf("key = %+v", key.Properties)
	}
	all, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(all), "not-a-real-password") {
		t.Error("the value of a variable is in the scan")
	}
}

func TestTrivyImageWithVulnerabilities(t *testing.T) {
	emptyHome(t)
	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_image.json")+"'")
	// The same image under two node ids is read once.
	local := model.Node{ID: model.LocalImageNodeID("sha256:" + hexID('f')), Type: model.NodeImage, Label: "x",
		Properties: map[string]any{model.PropImage: "debian:11-slim@sha256:" + hexID('a')}}
	got, err := NewTrivy(fixed{[]model.Node{imageNode('a', "debian:11-slim"), local}}, TrivyOptions{Path: program}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c := lines(t, calls); len(c) != 1 || !strings.HasSuffix(c[0], "-- debian@sha256:"+hexID('a')) {
		t.Errorf("calls = %q", c)
	}
	for _, id := range []string{model.ImageNodeID("sha256:" + hexID('a')), local.ID} {
		if n := len(edgesFrom(got.Edges, id, model.EdgeHasCVE)); n != 5 {
			t.Errorf("%s has %d vulnerabilities, want 5", id, n)
		}
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "past end of life") {
		t.Errorf("warnings = %q", got.Warnings)
	}
}

func TestImagesThatCannotBeScanned(t *testing.T) {
	emptyHome(t)
	digest := "@sha256:" + hexID('a')
	tests := []struct {
		name, id, reference, reason string
	}{
		{"no digest", model.LocalImageNodeID("sha256:" + hexID('f')), "nginx:1.18", "digest is not known"},
		{"option", "image:x", "--insecure", "not one Trivy can be given"},
		{"no reference", "image:x", "", "not one Trivy can be given"},
		{"metadata address", "image:x", "169.254.169.254/latest/meta-data" + digest, "metadata address"},
		{"metadata name", "image:x", "metadata.google.internal/x/y" + digest, "metadata address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_image.json")+"'")
			n := model.Node{ID: tt.id, Type: model.NodeImage, Label: "", Properties: map[string]any{model.PropImage: tt.reference}}
			got, err := NewTrivy(fixed{[]model.Node{n}}, TrivyOptions{Path: program}).Scan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if c := lines(t, calls); c != nil {
				t.Errorf("Trivy was run with %q", c)
			}
			p := got.Nodes[0].Properties
			if p[model.PropCVEScan] != model.CVEScanFailed || !strings.Contains(model.String(p, model.PropCVEScanError), tt.reason) {
				t.Errorf("properties = %v", p)
			}
			if len(got.Warnings) != 1 || got.Complete {
				t.Errorf("warnings = %q", got.Warnings)
			}
		})
	}
}

func TestManyImageFailuresAreSummed(t *testing.T) {
	emptyHome(t)
	program, _ := fakeTrivy(t, "exit 1")
	var nodes []model.Node
	for i := range 30 {
		nodes = append(nodes, imageNode("0123456789abcdefABCDEFGHIJKLMN"[i], "registry.example.com/app"+strings.Repeat("x", i+1)))
		nodes[i].ID = model.ImageNodeID("sha256:" + strings.Repeat("0", 62) + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16]))
	}
	got, err := NewTrivy(fixed{nodes}, TrivyOptions{Path: program}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Warnings) != maxImageWarnings+1 || !strings.Contains(got.Warnings[maxImageWarnings], "10 more images") {
		t.Errorf("%d warnings: %q", len(got.Warnings), got.Warnings[len(got.Warnings)-1])
	}
}

func TestImagesSkippedAndUnavailable(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "none")
	for status, opts := range map[string]TrivyOptions{
		model.CVEScanSkipped:     {Path: missingPath, Skip: true},
		model.CVEScanUnavailable: {Path: missingPath},
	} {
		got, err := NewTrivy(fixed{[]model.Node{imageNode('a', "app")}}, opts).Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Nodes[0].Properties[model.PropCVEScan] != status {
			t.Errorf("%s: %v", status, got.Nodes[0].Properties)
		}
		if (status == model.CVEScanSkipped) != got.Complete {
			t.Errorf("%s: complete = %v, %q", status, got.Complete, got.Warnings)
		}
	}
}

// Trivy offers the login variables to any registry, and a cluster names the
// registries it pulls from.
func TestRegistryLoginGoesOnlyToItsRegistry(t *testing.T) {
	const password = "zq-registry-" + "password"
	tests := []struct {
		name, host string
		want       bool
		warned     bool
	}{
		{"no registry named", "", false, true},
		{"another registry", "registry.example.com", false, true},
		{"the registry of the image", "evil.example.net", true, false},
		{"written in capitals", "Evil.Example.Net", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emptyHome(t)
			t.Setenv("TRIVY_USERNAME", "someone")
			t.Setenv("TRIVY_PASSWORD", password)
			t.Setenv("TRIVY_REGISTRY_TOKEN", password)
			program, _, envs := recording(t, "cat '"+fixture(t, "trivy_image_config.json")+"'")
			got, err := NewTrivy(fixed{[]model.Node{imageNode('a', "evil.example.net/app")}},
				TrivyOptions{Path: program, RegistryHost: tt.host}).Scan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			env := environments(t, envs)[0]
			for _, name := range []string{"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN"} {
				if _, ok := value(env, name); ok != tt.want {
					t.Errorf("%s passed on: %v, want %v", name, ok, tt.want)
				}
			}
			if warned := strings.Contains(strings.Join(got.Warnings, "\n"), "TRIVY_PASSWORD"); warned != tt.warned {
				t.Errorf("warnings = %q", got.Warnings)
			}
			if strings.Contains(strings.Join(got.Warnings, "\n"), password) {
				t.Error("the password is in a warning")
			}
		})
	}
}

func TestNewImage(t *testing.T) {
	digest := "sha256:" + hexID('a')
	// The digest in the recorded report, under the name it was read by.
	const recorded = "sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd"
	const localID = "sha256:fa40ac83a139a05a26cdb34efb0fe0c5183a6160f2a2950cd6d5b2136dd6b57a"
	tests := []struct {
		name, reference, report, id, target, source string
	}{
		{"by tag", "debian:11-slim", "trivy_image.json", model.ImageNodeID(recorded), "debian:11-slim", "debian:11-slim"},
		{"full name", "docker.io/library/debian:11-slim", "trivy_image.json", model.ImageNodeID(recorded), "docker.io/library/debian:11-slim", "docker.io/library/debian:11-slim"},
		{"by digest", "debian:11@" + digest, "trivy_image.json", model.ImageNodeID(digest), "debian@" + digest, "debian:11"},
		{"digest alone", "debian@" + digest, "trivy_image.json", model.ImageNodeID(digest), "debian@" + digest, "debian@" + digest},
		// The digest is of another repository, so it does not name this image.
		{"retagged", "acme/app:1", "trivy_image.json", model.LocalImageNodeID("sha256:d38033c65c2a9d9b288116787724b5bae6667f79d6e2592154042ba312759ff8"), "acme/app:1", "acme/app:1"},
		{"never pushed", "app:dev", "trivy_image_config.json", model.LocalImageNodeID(localID), "app:dev", "app:dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emptyHome(t)
			t.Setenv("TRIVY_PASSWORD", "zq-"+"password")
			program, calls, envs := recording(t, "cat '"+fixture(t, tt.report)+"'")
			image, err := NewImage(tt.reference, TrivyOptions{Path: program})
			if err != nil {
				t.Fatal(err)
			}
			got, err := image.Scan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			want := "image --format json --debug --no-progress --scanners vuln --disable-telemetry --skip-version-check --timeout 30m0s -- " + tt.target
			if c := lines(t, calls); len(c) != 1 || c[0] != want {
				t.Errorf("calls = %q, want %q", c, want)
			}
			// The user named the image, so its login goes with it.
			if _, ok := value(environments(t, envs)[0], "TRIVY_PASSWORD"); !ok {
				t.Error("the login was not passed on")
			}
			if got.Source != (model.Source{Kind: model.SourceImage, ID: tt.source, Label: tt.reference}) {
				t.Errorf("source = %+v", got.Source)
			}
			p := node(t, got.Nodes, tt.id).Properties
			if p[model.PropCVEScan] != model.CVEScanOK || p[model.PropProvider] != model.SourceImage || p[model.PropImage] != tt.reference {
				t.Errorf("properties = %v", p)
			}
			if err := model.CheckProperties(p); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestNewImageFailures(t *testing.T) {
	emptyHome(t)
	program, _ := fakeTrivy(t, "echo 'FATAL unauthorized: https://someone:zq-secret@registry.example.com/v2/' >&2; exit 1")
	// Without a digest there is nothing to record a failure on.
	image, err := NewImage("registry.example.com/app:1", TrivyOptions{Path: program})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := image.Scan(context.Background()); err == nil || !strings.Contains(err.Error(), "unauthorized") || strings.Contains(err.Error(), "zq-secret") {
		t.Errorf("err = %v", err)
	}
	digest := "sha256:" + hexID('a')
	image, err = NewImage("registry.example.com/app@"+digest, TrivyOptions{Path: program})
	if err != nil {
		t.Fatal(err)
	}
	got, err := image.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Complete || node(t, got.Nodes, model.ImageNodeID(digest)).Properties[model.PropCVEScan] != model.CVEScanFailed {
		t.Errorf("%+v", got)
	}

	missingPath := filepath.Join(t.TempDir(), "none")
	for reference, nodes := range map[string]int{"app:1": 0, "app@" + digest: 1} {
		image, err := NewImage(reference, TrivyOptions{Path: missingPath})
		if err != nil {
			t.Fatal(err)
		}
		got, err := image.Scan(context.Background())
		if err != nil || got.Complete || len(got.Nodes) != nodes {
			t.Errorf("%s: %v %+v", reference, err, got)
		}
	}
}

// An image with no packages still says who it runs as.
func TestImageWithoutPackagesKeepsItsFacts(t *testing.T) {
	emptyHome(t)
	const bare = `{"SchemaVersion":2,"Metadata":{"ImageConfig":{"config":{"User":""}}}}`
	program, _ := fakeTrivy(t, "echo '"+bare+"'")
	digest := "sha256:" + hexID('a')
	image, err := NewImage("app@"+digest, TrivyOptions{Path: program})
	if err != nil {
		t.Fatal(err)
	}
	named, err := image.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := NewTrivy(fixed{[]model.Node{imageNode('a', "app")}}, TrivyOptions{Path: program}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []*model.Scan{named, wrapped} {
		p := node(t, got.Nodes, model.ImageNodeID(digest)).Properties
		if p[model.PropIsRoot] != true || p[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
			t.Errorf("%v %q", p, got.Warnings)
		}
	}
}
