package collector

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// every runs a fake Trivy over each kind of target that has packages, and
// returns the node the result is on.
func every(t *testing.T, body string, check func(t *testing.T, got *model.Scan, p map[string]any)) {
	t.Helper()
	targets := map[string]func(t *testing.T, o TrivyOptions) (model.Collector, string){
		"docker": func(t *testing.T, o TrivyOptions) (model.Collector, string) {
			return NewTrivy(source{[]string{imageOne}}, o), model.ContainerNodeID(hexID('a'))
		},
		"registry image": func(t *testing.T, o TrivyOptions) (model.Collector, string) {
			return NewTrivy(fixed{[]model.Node{imageNode('a', "app")}}, o), model.ImageNodeID("sha256:" + hexID('a'))
		},
		"named image": func(t *testing.T, o TrivyOptions) (model.Collector, string) {
			i, err := NewImage("app@sha256:"+hexID('a'), o)
			if err != nil {
				t.Fatal(err)
			}
			return i, model.ImageNodeID("sha256:" + hexID('a'))
		},
		"disk": func(t *testing.T, o TrivyOptions) (model.Collector, string) {
			o.Snapshots = true
			m := machine("web", model.SourceAWS, "ami:ami-0123abcd", "us-east-1", time.Now())
			return NewTrivy(fixed{[]model.Node{m}}, o), m.ID
		},
		"host": func(t *testing.T, o TrivyOptions) (model.Collector, string) {
			h, err := NewHost(HostOptions{Root: linuxRoot(t, nil), Trivy: o})
			if err != nil {
				t.Fatal(err)
			}
			return h, "machine:host:" + machineHash("0123456789abcdef0123456789abcdef")
		},
	}
	for name, open := range targets {
		t.Run(name, func(t *testing.T) {
			emptyHome(t)
			program, _ := fakeTrivy(t, body)
			c, id := open(t, TrivyOptions{Path: program})
			got, err := c.Scan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			check(t, got, node(t, got.Nodes, id).Properties)
		})
	}
}

// Trivy leaves a package file it can not parse out of its report.
func TestUnparsedPackageFilesAreNotClean(t *testing.T) {
	every(t, "cat '"+fixture(t, "trivy_unparsed.log")+"' >&2; cat '"+fixture(t, "trivy_rootfs.json")+"'",
		func(t *testing.T, got *model.Scan, p map[string]any) {
			if p[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
				t.Errorf("cve_scan = %v, warnings = %q", p[model.PropCVEScan], got.Warnings)
			}
			all := strings.Join(got.Warnings, "\n")
			for _, name := range []string{"app/Pipfile.lock", "svc/pom.xml", "py/uv.lock", "venv/METADATA", "var/lib/dpkg/status"} {
				if !strings.Contains(all, name) {
					t.Errorf("%s is not named in %q", name, got.Warnings)
				}
			}
		})
}

func TestHarmlessLogLinesAreNotGaps(t *testing.T) {
	every(t, "cat '"+fixture(t, "trivy_harmless.log")+"' >&2; cat '"+fixture(t, "trivy_rootfs.json")+"'",
		func(t *testing.T, got *model.Scan, p map[string]any) {
			warnings := slices.DeleteFunc(got.Warnings, func(w string) bool { return w == "from the source" })
			if p[model.PropCVEScan] != model.CVEScanOK || len(warnings) > 0 {
				t.Errorf("cve_scan = %v, warnings = %q", p[model.PropCVEScan], got.Warnings)
			}
		})
}

// An analyzer error that names no file is still something not checked.
func TestUnnamedAnalysisErrorCounts(t *testing.T) {
	every(t, "printf '2026-12-30T22:30:04Z\\tDEBUG\\t[analyzer] Analysis error\\terr=\"rpm: unexpected EOF\"\\n' >&2; cat '"+fixture(t, "trivy_rootfs.json")+"'",
		func(t *testing.T, got *model.Scan, p map[string]any) {
			if p[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
				t.Errorf("cve_scan = %v, warnings = %q", p[model.PropCVEScan], got.Warnings)
			}
		})
}

// A known operating system with no packages at all means the list of them was
// deleted or could not be read.
func TestEmptyPackageListIsNotClean(t *testing.T) {
	const empty = `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`
	every(t, "echo '"+empty+"'", func(t *testing.T, got *model.Scan, p map[string]any) {
		if p[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
			t.Errorf("cve_scan = %v, warnings = %q", p[model.PropCVEScan], got.Warnings)
		}
		if _, known := p[model.PropEndOfLife]; known {
			t.Error("end of life is said of a system whose packages were not read")
		}
	})
}

// Minimal images that hold what they say, as Trivy 0.77.0 reports them.
func TestMinimalImagesDoNotWarn(t *testing.T) {
	for name, report := range map[string]string{
		// distroless static has a few packages and no vulnerabilities.
		"distroless": `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12.15"}},"Results":[{"Class":"os-pkgs","Packages":[{"Name":"base-files"}]}]}`,
		// A static program on scratch: no system, only the program's modules.
		"scratch": `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib"}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			emptyHome(t)
			program, _ := fakeTrivy(t, "echo '"+report+"'")
			got, err := NewTrivy(fixed{[]model.Node{imageNode('a', "app")}}, TrivyOptions{Path: program}).Scan(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got.Nodes[0].Properties[model.PropCVEScan] != model.CVEScanOK {
				t.Errorf("%v %q", got.Nodes[0].Properties, got.Warnings)
			}
			// Without a system Trivy can only say what the program holds.
			if name == "distroless" && !got.Complete {
				t.Errorf("warnings = %q", got.Warnings)
			}
		})
	}
}

// Trivy says nothing about a directory it may not list.
func TestHostScanNamesUnreadableDirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	emptyHome(t)
	root := linuxRoot(t, map[string]file{
		"srv/private/app/x": {content: "x"},
		// Skipped on purpose, so not a gap.
		"var/lib/docker/x": {content: "x"},
		"proc/1/x":         {content: "x"},
	})
	for _, closed := range []string{"srv/private", "var/lib/docker", "proc/1"} {
		dir := filepath.Join(root, closed)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o755) })
	}
	program, _ := fakeTrivy(t, "cat '"+fixture(t, "trivy_rootfs.json")+"'")
	got, _ := hostScan(t, root, TrivyOptions{Path: program})
	all := strings.Join(got.Warnings, "\n")
	if got.Complete || !strings.Contains(all, "directories that could not be read") || !strings.Contains(all, "1 (srv/private)") {
		t.Errorf("warnings = %q", got.Warnings)
	}
}
