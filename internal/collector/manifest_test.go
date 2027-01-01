package collector

import (
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

func TestManifestsWithoutALockFile(t *testing.T) {
	const gradle = "dependencies { implementation 'org.apache.logging.log4j:log4j-core:2.14.1' }"
	const csproj = `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="9.0.1"/></ItemGroup></Project>`
	tests := []struct {
		name  string
		files []string // "path" or "path=content"
		want  []string
	}{
		{"gradle and .NET", []string{"build.gradle=" + gradle, "app/App.csproj=" + csproj, "lib/build.gradle.kts=" + gradle},
			[]string{".NET (app/App.csproj)", "Gradle (build.gradle)", "Gradle (lib/build.gradle.kts)"}},
		{"the other ecosystems", []string{"build.sbt", "mix.exs", "pubspec.yaml", "Package.swift", "a.fsproj=" + csproj},
			[]string{".NET (a.fsproj)", "Dart (pubspec.yaml)", "Elixir (mix.exs)", "Scala (build.sbt)", "Swift (Package.swift)"}},
		{"their lock files", []string{"build.gradle=" + gradle, "gradle.lockfile", "a/A.csproj=" + csproj, "a/packages.lock.json",
			"b/B.csproj=" + csproj, "b/packages.config", "s/build.sbt", "s/build.sbt.lock", "m/mix.exs", "m/mix.lock",
			"d/pubspec.yaml", "d/pubspec.lock", "w/Package.swift", "w/Package.resolved"}, nil},
		{"nothing declared", []string{"build.gradle=plugins { id 'base' }", "x.csproj=<Project/>"}, nil},
		{"one lock file does not cover its neighbour", []string{"web/package.json", "web/package-lock.json", "api/package.json"},
			[]string{"npm (api/package.json)"}},
		{"a lock file below does not cover above", []string{"package.json", "examples/x/package-lock.json"},
			[]string{"npm (package.json)"}},
		{"workspaces", []string{"package.json", "package-lock.json", "packages/a/package.json",
			"pnpm/pnpm-lock.yaml", "pnpm/apps/web/package.json",
			"rust/Cargo.lock", "rust/Cargo.toml", "rust/crates/a/Cargo.toml"}, nil},
		{"another ecosystem's lock", []string{"Gemfile", "package-lock.json"}, []string{"Ruby (Gemfile)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]file{}
			for _, entry := range tt.files {
				name, content, _ := strings.Cut(entry, "=")
				files[name] = file{content: content}
			}
			emptyHome(t)
			program, _ := fakeTrivy(t, `echo '{"SchemaVersion":2}'`)
			got := codeCollector(t, tree(t, files), TrivyOptions{Path: program})
			var warned string
			for _, w := range got.Warnings {
				if rest, ok := strings.CutPrefix(w, "dependencies declared without a lock file were not checked: "); ok {
					warned = rest
				}
			}
			if want := some(tt.want); warned != want {
				t.Errorf("unlocked = %q, want %q (%q)", warned, want, got.Warnings)
			}
			// What was not checked is not counted as none.
			p := got.Nodes[0].Properties
			status, _ := p[model.PropCVEScan].(string)
			_, counted := p[model.PropCriticalCVEs]
			if unchecked := len(tt.want) > 0; (status == model.CVEScanFailed) != unchecked || counted == unchecked {
				t.Errorf("cve_scan = %q, critical_cves = %v", status, p[model.PropCriticalCVEs])
			}
		})
	}
}
