package collector

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func machine(name, provider, target, region string, made time.Time) model.Node {
	props := map[string]any{model.PropProvider: provider}
	if target != "" {
		props[model.PropScanTarget] = target
	}
	if region != "" {
		props[model.PropRegion] = region
	}
	if !made.IsZero() {
		props[model.PropScanTargetAt] = model.FormatTime(made)
	}
	return model.Node{ID: model.ResourceID(model.NodeMachine, provider, name), Type: model.NodeMachine, Label: name, Properties: props}
}

func TestDiskScans(t *testing.T) {
	emptyHome(t)
	const snapshot, image = "ebs:snap-0123456789abcdef0", "ami:ami-0123abcd"
	now := time.Now()
	source := fixed{[]model.Node{
		machine("web", model.SourceAWS, snapshot, "us-east-1", now.Add(-time.Hour)),
		machine("web-2", model.SourceAWS, snapshot, "us-east-1", now.Add(-time.Hour)),
		machine("old", model.SourceAWS, image, "eu-central-1", now.Add(-30*24*time.Hour)),
		machine("undated", model.SourceAWS, "ebs:snap-00000000", "us-gov-west-1", time.Time{}),
	}}
	program, calls, envs := recording(t, "cat '"+fixture(t, "trivy_rootfs.json")+"'")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	got, err := NewTrivy(source, TrivyOptions{Path: program, Snapshots: true, AWSProfile: "audit"}).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	line := func(region, target string) string {
		return "vm --format json --debug --no-progress --scanners vuln --aws-region " + region +
			" --disable-telemetry --skip-version-check --timeout 30m0s -- " + target
	}
	want := []string{line("us-east-1", snapshot), line("eu-central-1", image), line("us-gov-west-1", "ebs:snap-00000000")}
	if c := lines(t, calls); !slices.Equal(c, want) {
		t.Errorf("calls = %q, want %q", c, want)
	}
	for _, env := range environments(t, envs) {
		if v, _ := value(env, "AWS_PROFILE"); v != "audit" {
			t.Errorf("AWS_PROFILE = %q", v)
		}
		if _, ok := value(env, "AWS_ACCESS_KEY_ID"); !ok {
			t.Error("the AWS key was not passed on")
		}
	}
	for _, name := range []string{"web", "web-2", "old", "undated"} {
		id := model.ResourceID(model.NodeMachine, model.SourceAWS, name)
		p := node(t, got.Nodes, id).Properties
		if p[model.PropCVEScan] != model.CVEScanOK || p[model.PropOS] != "debian 12.15" {
			t.Errorf("%s: %v", name, p)
		}
		if n := len(edgesFrom(got.Edges, id, model.EdgeHasCVE)); n != 5 {
			t.Errorf("%s has %d vulnerabilities", name, n)
		}
	}
	warnings := strings.Join(got.Warnings, "\n")
	for _, w := range []string{"old come from a copy of its disk made 30 days ago", "undated come from a copy of its disk made at an unknown time"} {
		if !strings.Contains(warnings, w) {
			t.Errorf("no warning %q in %q", w, got.Warnings)
		}
	}
	if len(got.Warnings) != 2 {
		t.Errorf("warnings = %q", got.Warnings)
	}
}

func TestDisksOnlyWhenAskedAndOnlyKnownForms(t *testing.T) {
	emptyHome(t)
	const good = "ebs:snap-0123456789abcdef0"
	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_rootfs.json")+"'")
	run := func(snapshots bool, nodes ...model.Node) *model.Scan {
		t.Helper()
		got, err := NewTrivy(fixed{nodes}, TrivyOptions{Path: program, Snapshots: snapshots}).Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := run(false, machine("web", model.SourceAWS, good, "us-east-1", time.Now()))
	if lines(t, calls) != nil || got.Nodes[0].Properties[model.PropCVEScan] != nil || !got.Complete {
		t.Errorf("a disk was read without being asked: %+v", got)
	}

	for _, target := range []string{
		"snap-0123456789abcdef0", "ebs:snap-0123", "ebs:snap-0123456789abcdef0 --debug", "ebs:ami-0123abcd",
		"ami:ami-0123ABCD", "vm:/dev/sda", "/etc/passwd", "--aws-region=x", good + "\n-d",
	} {
		got := run(true, machine("web", model.SourceAWS, target, "us-east-1", time.Now()))
		if got.Nodes[0].Properties[model.PropCVEScan] != model.CVEScanFailed || got.Complete {
			t.Errorf("%q: %+v", target, got.Nodes[0].Properties)
		}
	}
	for _, region := range []string{"", "us-east", "--debug", "us-east-1 -d", "US-EAST-1"} {
		got := run(true, machine("web", model.SourceAWS, good, region, time.Now()))
		if got.Nodes[0].Properties[model.PropCVEScan] != model.CVEScanFailed {
			t.Errorf("region %q: %+v", region, got.Nodes[0].Properties)
		}
	}
	if c := lines(t, calls); c != nil {
		t.Errorf("Trivy was run with %q", c)
	}

	got = run(true, machine("a", model.SourceAzure, "", "", time.Time{}), machine("g", model.SourceGCP, good, "us-east-1", time.Time{}),
		machine("bare", model.SourceAWS, "", "us-east-1", time.Time{}), machine("h", model.SourceHost, "", "", time.Time{}))
	if lines(t, calls) != nil || len(got.Warnings) != 2 || !strings.Contains(got.Warnings[0], "Azure and Google Cloud") || !strings.Contains(got.Warnings[1], "1 (bare)") {
		t.Errorf("warnings = %q", got.Warnings)
	}
}

func TestDiskScanSkippedAndMissing(t *testing.T) {
	nodes := []model.Node{machine("web", model.SourceAWS, "ami:ami-0123abcd", "us-east-1", time.Now())}
	missingPath := filepath.Join(t.TempDir(), "none")
	for status, skip := range map[string]bool{model.CVEScanSkipped: true, model.CVEScanUnavailable: false} {
		got, err := NewTrivy(fixed{nodes}, TrivyOptions{Path: missingPath, Skip: skip, Snapshots: true}).Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Nodes[0].Properties[model.PropCVEScan] != status {
			t.Errorf("%+v", got.Nodes[0].Properties)
		}
	}
}

// Every kind of target gets the variables it needs and no other login.
func TestEnvironmentOfEachTarget(t *testing.T) {
	secrets := map[string]string{
		"GITHUB_TOKEN": "zq1", "GITLAB_TOKEN": "zq2", "KESTREL_HUB_TOKEN": "zq3", "KESTREL_WEBHOOK": "zq4",
		"TRIVY_SEVERITY": "LOW", "TRIVY_IGNOREFILE": "x", "TRIVY_SKIP_DB_UPDATE": "true", "TRIVY_INSECURE": "true",
		"AZURE_CLIENT_SECRET": "zq5", "AWS_SECRET_ACCESS_KEY": "zq6", "AWS_ENDPOINT_URL": "http://192.0.2.1",
		"GOOGLE_APPLICATION_CREDENTIALS": "/nowhere", "KUBECONFIG": "/nowhere", "SSH_AUTH_SOCK": "/nowhere",
		"DOCKER_CONFIG": "/nowhere", "TRIVY_PASSWORD": "zq7", "TRIVY_DB_REPOSITORY": "registry.example.com/db",
	}
	clouds := []string{"AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "GOOGLE_APPLICATION_CREDENTIALS"}
	logins := []string{"DOCKER_CONFIG"}
	always := []string{"TRIVY_DB_REPOSITORY"}

	dockerSource := source{[]string{imageOne}}
	image := fixed{[]model.Node{imageNode('a', "app")}}
	disk := fixed{[]model.Node{machine("web", model.SourceAWS, "ami:ami-0123abcd", "us-east-1", time.Now())}}
	tests := []struct {
		name    string
		collect func(o TrivyOptions) model.Collector
		allowed []string
	}{
		{"docker", func(o TrivyOptions) model.Collector { return NewTrivy(dockerSource, o) }, logins},
		{"registry", func(o TrivyOptions) model.Collector { return NewTrivy(image, o) }, slices.Concat(clouds, logins)},
		{"disk", func(o TrivyOptions) model.Collector {
			o.Snapshots = true
			return NewTrivy(disk, o)
		}, []string{"AWS_SECRET_ACCESS_KEY"}},
		{"host", func(o TrivyOptions) model.Collector {
			h, err := NewHost(HostOptions{Root: linuxRoot(t, nil), Trivy: o})
			if err != nil {
				t.Fatal(err)
			}
			return h
		}, nil},
		{"code", func(o TrivyOptions) model.Collector {
			c, err := NewCode(t.TempDir(), o)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emptyHome(t)
			for name, v := range secrets {
				t.Setenv(name, v)
			}
			program, _, envs := recording(t, "pwd >> '"+filepath.Join(t.TempDir(), "pwd")+"'; cat '"+fixture(t, "trivy_rootfs.json")+"'")
			if _, err := tt.collect(TrivyOptions{Path: program}).Scan(context.Background()); err != nil {
				t.Fatal(err)
			}
			all := environments(t, envs)
			if len(all) != 1 {
				t.Fatalf("Trivy ran %d times", len(all))
			}
			for name := range secrets {
				_, got := value(all[0], name)
				want := slices.Contains(tt.allowed, name) || slices.Contains(always, name)
				if got != want {
					t.Errorf("%s passed on: %v, want %v", name, got, want)
				}
			}
		})
	}
}
