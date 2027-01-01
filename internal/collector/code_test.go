package collector

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The fake secrets of the made-up repository, put together here so that no
// scanner takes this file for a leak.
var (
	fakeKeyID = "AKIA" + "QYLPMN5HFAKEKEY7"
	fakeToken = "ghp_" + strings.Repeat("FAKEfake", 4) + "1234"
)

const remoteURL = "https://someone:zq-remote-password@GitHub.com/Acme/App.git"

func repositoryFiles() map[string]file {
	return map[string]file{
		".git/config":  {content: "[core]\n\tfsmonitor = touch /nowhere\n[remote \"upstream\"]\n\turl = https://example.com/other/app\n[remote \"origin\"]\n\turl = " + remoteURL + "\n"},
		".trivyignore": {content: "CVE-2019-10744\n"},
		"app/env.sh":   {content: "export AWS_ACCESS_KEY_ID=" + fakeKeyID + "\nGITHUB_TOKEN=" + fakeToken + "\n"},
		"main.tf": {content: "#trivy:ignore:AVD-AWS-0107\nresource \"aws_security_group\" \"a\" {}\n" +
			"module \"remote\" {\n  source = \"git::https://example.invalid/mod.git\"\n}\n" +
			"module \"local\" {\n  source = \"./sub\"\n}\n"},
		"web/package.json": {content: "{}"},
		"Gemfile":          {content: ""},
		"Gemfile.lock":     {content: ""},
	}
}

func codeCollector(t *testing.T, dir string, o TrivyOptions) *model.Scan {
	t.Helper()
	c, err := NewCode(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCodeScan(t *testing.T) {
	emptyHome(t)
	dir := tree(t, repositoryFiles())
	program, calls, envs := recording(t, "cat '"+fixture(t, "trivy_code.log")+"' >&2; cat '"+fixture(t, "trivy_code.json")+"'")
	got := codeCollector(t, dir, TrivyOptions{Path: program})

	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "fs --format json --debug --no-progress --scanners vuln,misconfig,secret --disable-telemetry --skip-version-check --timeout 30m0s -- " + resolved
	if c := lines(t, calls); len(c) != 1 || c[0] != want {
		t.Errorf("calls = %q, want %q", c, want)
	}

	if got.Source != (model.Source{Kind: model.SourceCode, ID: "github.com/acme/app", Label: "github.com/acme/app"}) {
		t.Errorf("source = %+v", got.Source)
	}
	repo := model.RepositoryNodeID("github.com/acme/app")
	p := node(t, got.Nodes, repo).Properties
	for name, v := range map[string]any{
		model.PropProvider: "code", model.PropCVEScan: model.CVEScanFailed, model.PropCriticalCVEs: 2, model.PropHighCVEs: 2,
		model.PropSuppressedChecks: true, model.PropUnpinnedModules: true,
	} {
		if p[name] != v {
			t.Errorf("%s = %v, want %v", name, p[name], v)
		}
	}
	cves := edgesFrom(got.Edges, repo, model.EdgeHasCVE)
	if len(cves) != 7 || cves[0].Properties[model.PropFile] != "app/package-lock.json" || cves[0].Properties[model.PropPackage] != "lodash" {
		t.Errorf("vulnerabilities = %d %+v", len(cves), cves)
	}
	if n := len(edgesFrom(got.Edges, repo, model.EdgeHasIssue)); n != 9 {
		t.Errorf("%d issues, want 9", n)
	}
	issue := node(t, got.Nodes, "code_issue:code:github.com/acme/app/main.tf:AWS-0107:12")
	for name, v := range map[string]any{
		model.PropSeverity: "HIGH", model.PropCategory: "infrastructure", model.PropNativeType: "AWS-0107",
		model.PropFile: "main.tf", model.PropLine: 12,
	} {
		if issue.Properties[name] != v {
			t.Errorf("issue %s = %v, want %v", name, issue.Properties[name], v)
		}
	}
	for id, category := range map[string]string{"k8s/pod.yaml:KSV-0017:7": "kubernetes", "Dockerfile:DS-0002:2": "dockerfile", "cfn/stack.yaml:AWS-0092:6": "infrastructure"} {
		if c := node(t, got.Nodes, "code_issue:code:github.com/acme/app/"+id).Properties[model.PropCategory]; c != category {
			t.Errorf("%s is %v", id, c)
		}
	}
	// A check without a line has none.
	if _, ok := node(t, got.Nodes, "code_issue:code:github.com/acme/app/Dockerfile:DS-0026:0").Properties[model.PropLine]; ok {
		t.Error("line 0 was recorded")
	}
	secrets := edgesFrom(got.Edges, repo, model.EdgeHasSecret)
	if len(secrets) != 2 {
		t.Fatalf("secrets = %+v", secrets)
	}
	key := node(t, got.Nodes, model.SecretNodeID(repo, "app/env.sh:1:aws-access-key-id"))
	if key.Properties[model.PropKeyID] != fakeKeyID || key.Properties[model.PropLine] != 1 {
		t.Errorf("key = %+v", key.Properties)
	}
	token := node(t, got.Nodes, model.SecretNodeID(repo, "app/env.sh:2:github-pat"))
	if _, ok := token.Properties[model.PropKeyID]; ok {
		t.Errorf("token = %+v", token.Properties)
	}
	for _, n := range got.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s: %v", n.ID, err)
		}
	}

	all, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	// Neither a secret, a password in an address nor the text of a logged
	// line may come through.
	for _, never := range []string{fakeToken, "zq-remote-password", "example.invalid", "Cloning into", "bucket = "} {
		if strings.Contains(string(all), never) {
			t.Errorf("the scan holds %q", never)
		}
	}

	warnings := strings.Join(got.Warnings, "\n")
	for _, w := range []string{
		"turn Trivy checks off, and what they switch off is not reported, in: main.tf", ".trivyignore", "they are called from: main.tf",
		"without a lock file were not checked: npm (web/package.json)",
		"could not read or parse, so what is in them was not checked: 2 (bad.tf, package-lock.json)",
		"could not be downloaded and were not checked; they are referred to in: 1 (ok/main.tf)",
	} {
		if !strings.Contains(warnings, w) {
			t.Errorf("no warning %q in:\n%s", w, warnings)
		}
	}
	if len(got.Warnings) != 6 || got.Complete {
		t.Errorf("%d warnings:\n%s", len(got.Warnings), warnings)
	}

	env := environments(t, envs)[0]
	home, _ := value(env, "HOME")
	if home == "" || home == os.Getenv("HOME") {
		t.Errorf("HOME = %q", home)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{
		"TRIVY_CACHE_DIR": filepath.Join(cache, "trivy"), "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_TERMINAL_PROMPT": "0", "AWS_EC2_METADATA_DISABLED": "true", "GCE_METADATA_HOST": "127.0.0.1:1",
	} {
		if got, _ := value(env, name); got != v {
			t.Errorf("%s = %q, want %q", name, got, v)
		}
	}
}

func TestCodeScanKeepsTheCacheThatWasNamed(t *testing.T) {
	emptyHome(t)
	t.Setenv("TRIVY_CACHE_DIR", "named/cache")
	program, _, envs := recording(t, "cat '"+fixture(t, "trivy_code.json")+"'")
	codeCollector(t, t.TempDir(), TrivyOptions{Path: program})
	want, err := filepath.Abs("named/cache")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := value(environments(t, envs)[0], "TRIVY_CACHE_DIR"); got != want {
		t.Errorf("TRIVY_CACHE_DIR = %q, want %q", got, want)
	}
}

func TestCodeWithoutVulnerabilities(t *testing.T) {
	emptyHome(t)
	dir := t.TempDir()
	missingPath := filepath.Join(t.TempDir(), "none")
	repoOf := func(s *model.Scan) model.Node { return s.Nodes[0] }

	// No Trivy: what is read without it is still there.
	got := codeCollector(t, dir, TrivyOptions{Path: missingPath})
	p := repoOf(got).Properties
	if got.Complete || p[model.PropCVEScan] != model.CVEScanUnavailable || p[model.PropSuppressedChecks] != false {
		t.Errorf("missing: %v %q", p, got.Warnings)
	}
	if _, ok := p[model.PropCriticalCVEs]; ok {
		t.Error("vulnerabilities that were not looked for are counted")
	}
	if !strings.HasPrefix(got.Source.ID, "local/") || got.Source.Label != filepath.Base(dir) {
		t.Errorf("source = %+v", got.Source)
	}

	program, _ := fakeTrivy(t, "echo 'FATAL boom' >&2; exit 1")
	got = codeCollector(t, dir, TrivyOptions{Path: program})
	p = repoOf(got).Properties
	if got.Complete || p[model.PropCVEScan] != model.CVEScanFailed || !strings.Contains(strings.Join(got.Warnings, " "), "boom") {
		t.Errorf("failed: %v %q", p, got.Warnings)
	}

	program, calls := fakeTrivy(t, "cat '"+fixture(t, "trivy_code.json")+"'")
	got = codeCollector(t, dir, TrivyOptions{Path: program, Skip: true})
	p = repoOf(got).Properties
	if p[model.PropCVEScan] != model.CVEScanSkipped || p[model.PropCriticalCVEs] != nil {
		t.Errorf("skipped: %v", p)
	}
	if c := lines(t, calls); !strings.Contains(c[0], "--scanners misconfig,secret ") {
		t.Errorf("calls = %q", c)
	}

	// A directory with nothing in it for Trivy is not a failure.
	program, _ = fakeTrivy(t, `echo '{"SchemaVersion":2}'`)
	got = codeCollector(t, dir, TrivyOptions{Path: program})
	p = repoOf(got).Properties
	if !got.Complete || p[model.PropCVEScan] != model.CVEScanOK || p[model.PropCriticalCVEs] != 0 {
		t.Errorf("empty: %v %q", p, got.Warnings)
	}

	if _, err := NewCode(missingPath, TrivyOptions{}); err == nil {
		t.Error("a directory that is not there was accepted")
	}
}

func TestRepositoryRemote(t *testing.T) {
	origin := func(url string) map[string]file {
		return map[string]file{".git/config": {content: "[remote \"origin\"]\n\turl = " + url + "\n"}}
	}
	tests := []struct {
		name  string
		files map[string]file
		want  string
		warns bool
	}{
		{"no repository", nil, "", false},
		{"https", origin(remoteURL), "github.com/acme/app", false},
		{"ssh", origin("git@example.com:team/app.git"), "example.com/team/app", false},
		{"quoted", origin(`"https://example.com/team/app"`), "example.com/team/app", false},
		{"a directory", origin("/srv/git/app.git"), "", false},
		{"a helper command", origin("ext::sh -c id"), "", false},
		{"first remote without an origin", map[string]file{".git/config": {content: "[remote \"a\"]\nurl=https://example.com/a/b\n[remote \"b\"]\nurl=https://example.com/c/d\n"}}, "example.com/a/b", false},
		{"other sections", map[string]file{".git/config": {content: "[include]\npath = /etc/passwd\n[submodule \"x\"]\nurl = https://example.com/x/y\n"}}, "", false},
		{"a worktree", map[string]file{".git": {content: "gitdir: /somewhere/else\n"}}, "", true},
		{"a link to another configuration", map[string]file{".git/config": {link: "../../../../../../etc/gitconfig"}}, "", true},
		{"a git directory elsewhere", map[string]file{".git": {link: "/tmp"}}, "", true},
		{"a pipe", map[string]file{".git/config": {mode: os.ModeNamedPipe}}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := os.OpenRoot(tree(t, tt.files))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			got, warning := repositoryRemote(rootFiles{r})
			if got != tt.want || (warning != "") != tt.warns {
				t.Errorf("remote = %q, warning = %q", got, warning)
			}
		})
	}
}

func TestModuleSources(t *testing.T) {
	tests := []struct {
		name, text       string
		remote, unpinned bool
	}{
		{"local", "module \"a\" {\n  source = \"./a\"\n}\nmodule \"b\" {\n  source = \"../b\"\n}", false, false},
		{"a provider is not a module", "terraform {\n  required_providers {\n    aws = {\n      source = \"hashicorp/aws\"\n    }\n  }\n}", false, false},
		{"registry with a version", "module \"a\" {\n  source  = \"hashicorp/consul/aws\"\n  version = \"0.1.0\"\n}", true, false},
		{"registry without", "module \"a\" {\n  source = \"hashicorp/consul/aws\"\n}", true, true},
		{"git with a ref", "module \"a\" {\n  source = \"git::https://example.com/m.git?ref=v1\"\n}", true, false},
		{"git without", "module \"a\" {\n  source = \"github.com/acme/m\"\n}", true, true},
		{"a map before the source", "module \"a\" {\n  tags = {\n    source = \"x\"\n  }\n  source = \"./a\"\n}", false, false},
		{"on one line", "module \"a\" { source = \"github.com/acme/m\" }", true, true},
		{"the second of two", "module \"a\" {\n  source = \"./a\"\n}\n\nmodule \"b\" {\n  source = \"s3::https://s3.amazonaws.com/b/m.zip\"\n}", true, true},
	}
	for _, tt := range tests {
		remote, unpinned := moduleSources(tt.text)
		if remote != tt.remote || unpinned != tt.unpinned {
			t.Errorf("%s: remote %v, unpinned %v", tt.name, remote, unpinned)
		}
	}
}

func TestIgnoreCommentsAndLinksInATree(t *testing.T) {
	outside := tree(t, map[string]file{"x.tf": {content: "#trivy:ignore:x\n"}})
	read := func(files map[string]file) repoTree {
		r, err := os.OpenRoot(tree(t, files))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		return readTree(rootFiles{r})
	}
	for name, content := range map[string]string{
		"a.tf": "  # tfsec:ignore:aws-x\n", "b.yaml": "x: 1 #trivy:ignore:KSV001\n", "Dockerfile": "# trivy:ignore:AVD-DS-0002\n", "c.tf": "// trivy:ignore:x\n",
	} {
		if got := read(map[string]file{name: {content: content}}); len(got.ignored) != 1 || got.partial {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, content := range map[string]string{"a.tf": "# why we trivy this\n", "notes.md": "#trivy:ignore:x\n"} {
		if got := read(map[string]file{name: {content: content}}); len(got.ignored) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	got := read(map[string]file{
		"link.tf": {link: filepath.Join(outside, "x.tf")}, "dir": {link: outside},
		"pipe.tf": {mode: os.ModeNamedPipe}, ".git/x.tf": {content: "#trivy:ignore:x\n"},
	})
	if len(got.ignored) != 0 || got.partial {
		t.Errorf("read outside the tree: %+v", got)
	}
	got = read(map[string]file{"big.tf": {content: strings.Repeat("#", maxTextFile+1)}})
	if !got.partial {
		t.Error("a file that was not read is not said")
	}
}

// What was not read can not be said to hold no comments.
func TestPartlyReadTreeIsNotClean(t *testing.T) {
	emptyHome(t)
	dir := tree(t, map[string]file{"big.tf": {content: strings.Repeat("#", maxTextFile+1)}})
	program, _ := fakeTrivy(t, `echo '{"SchemaVersion":2}'`)
	got := codeCollector(t, dir, TrivyOptions{Path: program})
	p := got.Nodes[0].Properties
	if _, ok := p[model.PropSuppressedChecks]; ok || got.Complete {
		t.Errorf("%v %q", p, got.Warnings)
	}
}

// OpenSSH finds its keys and settings through the user database, not through
// HOME. A module the scanned code names by an ssh address must not be able to
// make Trivy's git, or anything else it starts, offer them. The ssh on PATH
// here is a fake that only says it was called.
func TestCodeScanCanNotUseSSH(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	emptyHome(t)
	fakes := t.TempDir()
	called := filepath.Join(fakes, "called")
	if err := os.WriteFile(filepath.Join(fakes, "ssh"), []byte("#!/bin/sh\necho \"$@\" >> '"+called+"'\nexit 255\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakes+string(os.PathListSeparator)+os.Getenv("PATH"))
	// The user's own settings must not reach git either.
	t.Setenv("GIT_SSH_COMMAND", filepath.Join(fakes, "ssh"))
	t.Setenv("GIT_SSH", filepath.Join(fakes, "ssh"))
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(fakes, "agent"))
	out := filepath.Join(t.TempDir(), "out")
	// What a module downloader does: git by both forms of address, the ssh
	// command with a key added, and ssh by name as other tools call it.
	body := "{ '" + git + "' ls-remote ssh://git@example.invalid/m.git; '" + git + "' ls-remote git@example.invalid:m.git;" +
		" sh -c \"$GIT_SSH_COMMAND -i key git@example.invalid\"; ssh git@example.invalid; } >'" + out + "' 2>&1; echo '{\"SchemaVersion\":2}'"
	program, _, envs := recording(t, body)
	codeCollector(t, t.TempDir(), TrivyOptions{Path: program})

	if calls := lines(t, called); calls != nil {
		t.Errorf("ssh was run: %q (git said %q)", calls, lines(t, out))
	}
	env := environments(t, envs)[0]
	for name, v := range map[string]string{
		"GIT_ALLOW_PROTOCOL": "https", "GIT_SSH_COMMAND": "false", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_SYSTEM": os.DevNull, "HGRCPATH": "",
		// An empty helper clears any that git was built with.
		"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "credential.helper", "GIT_CONFIG_VALUE_0": "",
	} {
		if got, ok := value(env, name); !ok || got != v {
			t.Errorf("%s = %q (set: %v), want %q", name, got, ok, v)
		}
	}
	for _, name := range []string{"SSH_AUTH_SOCK", "GIT_SSH"} {
		if _, ok := value(env, name); ok {
			t.Errorf("%s was passed on", name)
		}
	}
}

// With every file read and every manifest locked, the counts are the answer.
func TestCodeScanOfEverythingIsOK(t *testing.T) {
	emptyHome(t)
	program, _ := fakeTrivy(t, "cat '"+fixture(t, "trivy_harmless.log")+"' >&2; cat '"+fixture(t, "trivy_code.json")+"'")
	got := codeCollector(t, tree(t, map[string]file{"package.json": {content: "{}"}, "package-lock.json": {content: "{}"}}), TrivyOptions{Path: program})
	p := got.Nodes[0].Properties
	if p[model.PropCVEScan] != model.CVEScanOK || p[model.PropCriticalCVEs] != 2 || !got.Complete {
		t.Errorf("%v %q", p, got.Warnings)
	}
}

// A lock file that could not be parsed says nothing, not "none".
func TestCodeScanOfAnUnreadLockFile(t *testing.T) {
	emptyHome(t)
	program, _ := fakeTrivy(t, "cat '"+fixture(t, "trivy_unparsed.log")+"' >&2; echo '{\"SchemaVersion\":2}'")
	got := codeCollector(t, t.TempDir(), TrivyOptions{Path: program})
	p := got.Nodes[0].Properties
	_, critical := p[model.PropCriticalCVEs]
	_, high := p[model.PropHighCVEs]
	if p[model.PropCVEScan] != model.CVEScanFailed || critical || high || got.Complete {
		t.Errorf("%v %q", p, got.Warnings)
	}
	if !strings.Contains(strings.Join(got.Warnings, "\n"), "app/Pipfile.lock") {
		t.Errorf("warnings = %q", got.Warnings)
	}
}
