package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

type source struct {
	images []string
}

func (s source) Scan(context.Context) (*model.Scan, error) {
	var nodes []model.Node
	for i, image := range s.images {
		id := hexID(byte('a' + i))
		nodes = append(nodes, model.Node{
			ID: model.ContainerNodeID(id), Type: model.NodeContainer, Label: "c" + string(rune('a'+i)),
			Properties: map[string]any{model.PropImageID: image},
		})
	}
	return &model.Scan{Source: model.Source{Kind: model.SourceDocker, ID: "h"}, Nodes: nodes, Warnings: []string{"from the source"}}, nil
}

// parts scans and returns what was found apart.
func parts(c model.Collector) ([]model.Node, []model.Edge, []string, error) {
	s, err := c.Scan(context.Background())
	if err != nil {
		return nil, nil, nil, err
	}
	return s.Nodes, s.Edges, s.Warnings, nil
}

var (
	imageOne = "sha256:" + hexID('1')
	imageTwo = "sha256:" + hexID('2')
)

// fakeTrivy writes a script that records its arguments and then runs body.
func fakeTrivy(t *testing.T, body string) (program, calls string) {
	t.Helper()
	dir := t.TempDir()
	program, calls = filepath.Join(dir, "trivy"), filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$@\" >> '" + calls + "'\n" + body + "\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return program, calls
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func lines(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestTrivyAddsVulnerabilities(t *testing.T) {
	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_vulnerable.json")+"'")
	trivy := NewTrivy(source{[]string{imageOne, imageOne}}, TrivyOptions{Path: program})
	nodes, edges, warnings, err := parts(trivy)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"image --format json --debug --no-progress --scanners vuln --image-src docker --disable-telemetry --skip-version-check --timeout 30m0s -- " + imageOne}
	if got := lines(t, calls); !slices.Equal(got, want) {
		t.Errorf("calls = %q, want one run per image: %q", got, want)
	}
	// The report is of a release that is past end of life.
	if len(warnings) != 2 || !strings.Contains(warnings[1], "ca, cb may be missing: debian 10.9") {
		t.Errorf("warnings = %v", warnings)
	}
	for _, id := range []byte{'a', 'b'} {
		n := node(t, nodes, model.ContainerNodeID(hexID(id)))
		if model.String(n.Properties, model.PropCVEScan) != model.CVEScanOK {
			t.Errorf("cve_scan = %v", n.Properties)
		}
		got := edgesFrom(edges, n.ID, model.EdgeHasCVE)
		if len(got) != 4 {
			t.Errorf("edges = %d, want 4 (one per package)", len(got))
		}
	}
	critical := node(t, nodes, model.CVENodeID("CVE-2021-3711"))
	if model.String(critical.Properties, model.PropSeverity) != model.SeverityCritical {
		t.Errorf("severity = %v", critical.Properties)
	}
	odd := node(t, nodes, model.CVENodeID("TEMP-0841856-B18BAF"))
	if model.String(odd.Properties, model.PropSeverity) != model.SeverityUnknown {
		t.Errorf("severity = %v", odd.Properties)
	}
	e := edgesFrom(edges, model.ContainerNodeID(hexID('a')), model.EdgeHasCVE)[0]
	if model.String(e.Properties, model.PropPackage) != "libssl1.1" || model.String(e.Properties, model.PropFixedVersion) != "1.1.1d-0+deb10u7" {
		t.Errorf("edge = %+v", e.Properties)
	}
	cves := 0
	for _, n := range nodes {
		if n.Type == model.NodeCVE {
			cves++
		}
	}
	if cves != 3 {
		t.Errorf("cve nodes = %d", cves)
	}
}

func TestTrivyCleanImage(t *testing.T) {
	program, _ := fakeTrivy(t, "cat '"+fixture(t, "trivy_clean.json")+"'")
	nodes, edges, _, err := parts(NewTrivy(source{[]string{imageOne}}, TrivyOptions{Path: program}))
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 0 || model.String(nodes[0].Properties, model.PropCVEScan) != model.CVEScanOK {
		t.Errorf("nodes = %+v, edges = %+v", nodes, edges)
	}
}

func TestTrivyFailures(t *testing.T) {
	tests := []struct {
		name, body, reason string
		opts               TrivyOptions
	}{
		{"exit status", "echo first >&2; echo 'no database' >&2; exit 1", "no database", TrivyOptions{}},
		{"not json", "echo hello", "not a report", TrivyOptions{}},
		{"other schema", `echo '{"SchemaVersion":3,"Results":[{}]}'`, "not a report", TrivyOptions{}},
		{"empty object", "echo '{}'", "not a report", TrivyOptions{}},
		{"nothing checked", `echo '{"SchemaVersion":2}'`, "nothing it could check", TrivyOptions{}},
		{"no id", `echo '{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}]}'`, "without an id", TrivyOptions{}},
		{"too much output", "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done", "larger than", TrivyOptions{MaxOutput: 4096}},
		{"too slow", "sleep 60", "did not finish", TrivyOptions{Timeout: 200 * time.Millisecond}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program, _ := fakeTrivy(t, tt.body)
			tt.opts.Path = program
			start := time.Now()
			nodes, edges, warnings, err := parts(NewTrivy(source{[]string{imageOne}}, tt.opts))
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > 30*time.Second {
				t.Error("the limit did not stop Trivy")
			}
			p := nodes[0].Properties
			if model.String(p, model.PropCVEScan) != model.CVEScanFailed || !strings.Contains(model.String(p, model.PropCVEScanError), tt.reason) {
				t.Errorf("properties = %v", p)
			}
			if len(edges) != 0 {
				t.Errorf("edges = %v", edges)
			}
			if len(warnings) != 2 || !strings.Contains(warnings[1], "ca are unknown") {
				t.Errorf("warnings = %v", warnings)
			}
		})
	}
}

func TestTrivyOneFailureDoesNotHideOthers(t *testing.T) {
	program, _ := fakeTrivy(t, "case \"$*\" in *"+hexID('1')+") exit 1;; esac; cat '"+fixture(t, "trivy_vulnerable.json")+"'")
	nodes, edges, warnings, err := parts(NewTrivy(source{[]string{imageOne, imageTwo}}, TrivyOptions{Path: program}))
	if err != nil {
		t.Fatal(err)
	}
	if model.String(nodes[0].Properties, model.PropCVEScan) != model.CVEScanFailed || model.String(nodes[1].Properties, model.PropCVEScan) != model.CVEScanOK {
		t.Errorf("nodes = %+v", nodes[:2])
	}
	if len(edgesFrom(edges, nodes[1].ID, model.EdgeHasCVE)) != 4 || len(warnings) != 3 {
		t.Errorf("edges = %d, warnings = %v", len(edges), warnings)
	}
}

func TestImageIDCannotBecomeAnOption(t *testing.T) {
	for _, bad := range []string{
		"", "nginx:1.18", "--config=/tmp/x", "-h", "sha256:abc",
		imageOne + " --insecure", imageOne + "\n--insecure", "sha256:" + strings.Repeat("A", 64),
	} {
		program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_clean.json")+"'")
		nodes, _, warnings, err := parts(NewTrivy(source{[]string{bad}}, TrivyOptions{Path: program}))
		if err != nil {
			t.Fatal(err)
		}
		if got := lines(t, calls); got != nil {
			t.Errorf("image %q: Trivy was run with %q", bad, got)
		}
		if model.String(nodes[0].Properties, model.PropCVEScan) != model.CVEScanFailed || len(warnings) != 2 {
			t.Errorf("image %q: %v %v", bad, nodes[0].Properties, warnings)
		}
	}
}

func TestTrivyEnvironment(t *testing.T) {
	t.Setenv("KESTREL_WEBHOOK", "https://hooks.example/zq-token")
	// Each of these hides vulnerabilities.
	t.Setenv("TRIVY_SEVERITY", "LOW")
	t.Setenv("TRIVY_IGNOREFILE", "/etc/passwd")
	t.Setenv("TRIVY_CONFIG", "/etc/trivy.yaml")
	t.Setenv("TRIVY_CACHE_DIR", "relative/cache")
	t.Setenv("TRIVY_DB_REPOSITORY", "registry.example/db")
	env := filepath.Join(t.TempDir(), "env")
	program, _ := fakeTrivy(t, "env > '"+env+"'; cat '"+fixture(t, "trivy_clean.json")+"'")
	_, _, _, err := parts(NewTrivy(source{[]string{imageOne}}, TrivyOptions{Path: program, DockerHost: "unix:///x.sock"}))
	if err != nil {
		t.Fatal(err)
	}
	got := lines(t, env)
	if !slices.Contains(got, "DOCKER_HOST=unix:///x.sock") {
		t.Error("DOCKER_HOST was not passed on")
	}
	if strings.Contains(strings.Join(got, "\n"), "zq-token") {
		t.Error("the webhook was passed to Trivy")
	}
	for _, v := range got {
		for _, name := range []string{"TRIVY_SEVERITY=", "TRIVY_IGNOREFILE=", "TRIVY_CONFIG="} {
			if strings.HasPrefix(v, name) {
				t.Errorf("Trivy was given %s", v)
			}
		}
	}
	cache, err := filepath.Abs("relative/cache")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TRIVY_CACHE_DIR=" + cache, "TRIVY_DB_REPOSITORY=registry.example/db"} {
		if !slices.Contains(got, want) {
			t.Errorf("Trivy was not given %s", want)
		}
	}
}

// Trivy reads trivy.yaml and .trivyignore from the directory it runs in.
func TestTrivyRunsInAnEmptyDirectory(t *testing.T) {
	clean := fixture(t, "trivy_clean.json")
	here := t.TempDir()
	t.Chdir(here)
	seen := filepath.Join(t.TempDir(), "seen")
	program, _ := fakeTrivy(t, "pwd > '"+seen+"'; ls -A >> '"+seen+"'; cat '"+clean+"'")
	if err := os.WriteFile(filepath.Join(here, ".trivyignore"), []byte("CVE-2021-3711\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A program named relative to where Kestrel runs must still be found.
	relative, err := filepath.Rel(here, program)
	if err != nil {
		t.Fatal(err)
	}
	nodes, _, _, err := parts(NewTrivy(source{[]string{imageOne}}, TrivyOptions{Path: relative}))
	if err != nil {
		t.Fatal(err)
	}
	if model.String(nodes[0].Properties, model.PropCVEScan) != model.CVEScanOK {
		t.Fatalf("%v", nodes[0].Properties)
	}
	got := lines(t, seen)
	if len(got) != 1 {
		t.Errorf("Trivy's directory holds %q", got[1:])
	}
	if _, err := os.Stat(got[0]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory was left behind: %v", err)
	}
}

func TestTrivyPartialCoverage(t *testing.T) {
	const found = `"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"CRITICAL"}]`
	for name, tt := range map[string]struct {
		report, status, warning string
	}{
		"end of life": {`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"10.9","EOSL":true}},"Results":[{"Class":"os-pkgs",` + found + `}]}`,
			model.CVEScanOK, "debian 10.9 is past end of life"},
		"system packages not checked": {`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"weird","Name":"1"}},"Results":[{"Class":"lang-pkgs",` + found + `}]}`,
			model.CVEScanFailed, "operating system (weird 1) were not checked"},
		"no operating system": {`{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs",` + found + `}]}`,
			model.CVEScanOK, "no operating system was recognised"},
	} {
		t.Run(name, func(t *testing.T) {
			program, _ := fakeTrivy(t, "echo '"+tt.report+"'")
			nodes, edges, warnings, err := parts(NewTrivy(source{[]string{imageOne}}, TrivyOptions{Path: program}))
			if err != nil {
				t.Fatal(err)
			}
			if got := model.String(nodes[0].Properties, model.PropCVEScan); got != tt.status {
				t.Errorf("cve_scan = %q, want %q", got, tt.status)
			}
			// What was found is kept either way.
			if len(edgesFrom(edges, nodes[0].ID, model.EdgeHasCVE)) != 1 {
				t.Errorf("edges = %v", edges)
			}
			if len(warnings) != 2 || !strings.Contains(warnings[1], tt.warning) {
				t.Errorf("warnings = %v, want %q", warnings, tt.warning)
			}
		})
	}
}

func TestTrivyUnavailableAndSkipped(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-trivy")
	tests := []struct {
		name, status string
		opts         TrivyOptions
		warnings     int
	}{
		{"missing", model.CVEScanUnavailable, TrivyOptions{Path: missing}, 2},
		{"skipped", model.CVEScanSkipped, TrivyOptions{Path: missing, Skip: true}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodes, _, warnings, err := parts(NewTrivy(source{[]string{imageOne, imageTwo}}, tt.opts))
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range nodes {
				if model.String(n.Properties, model.PropCVEScan) != tt.status {
					t.Errorf("cve_scan = %v", n.Properties)
				}
			}
			if len(warnings) != tt.warnings {
				t.Errorf("warnings = %v", warnings)
			}
			if tt.warnings == 2 && !strings.Contains(warnings[1], "Install Trivy") {
				t.Errorf("warning does not say what to do: %q", warnings[1])
			}
		})
	}
}

func TestTrivyCancelled(t *testing.T) {
	program, _ := fakeTrivy(t, "sleep 60")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := NewTrivy(source{[]string{imageOne}}, TrivyOptions{Path: program}).Scan(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v", err)
	}
}

func TestLongTrivyErrorKeepsItsCause(t *testing.T) {
	got := cause("FATAL scan failed: " + strings.Repeat("layer: ", 200) + "no space left on device")
	if !strings.HasPrefix(got, "FATAL scan failed") || !strings.HasSuffix(got, "no space left on device") || len(got) > 405 {
		t.Errorf("%d characters: %s", len(got), got)
	}
}
