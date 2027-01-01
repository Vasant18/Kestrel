package collector

import (
	"bufio"
	"bytes"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxTreeEntries = 200_000
	maxTreeBytes   = 256 << 20
	maxTextFile    = 1 << 20
)

// repositoryRemote returns "host/owner/name" from the repository's own
// configuration. The file is only read: git is never run, because a repository's
// configuration can name programs for git to start. Included files are not
// followed, and CleanRepository drops any user name or password.
func repositoryRemote(f rootFiles) (repo, warning string) {
	info, err := f.root.Lstat(".git")
	switch {
	case err != nil:
		return "", ""
	case !info.IsDir():
		return "", "the address of the repository was not read: .git is not a directory, as in a worktree or a submodule"
	}
	data, err := f.read(".git/config", maxHostFile)
	if err != nil {
		return "", "the address of the repository was not read: " + reason(err)
	}
	section, first := "", ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(section, `[remote "`) || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		clean := model.CleanRepository(strings.Trim(strings.TrimSpace(value), `"`))
		if clean == "" || len(clean) > 300 || strings.ContainsFunc(clean, isControl) {
			continue
		}
		if section == `[remote "origin"]` {
			return clean, ""
		}
		if first == "" {
			first = clean
		}
	}
	return first, ""
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// repoTree is what Kestrel reads of a repository itself, about what Trivy leaves
// out of its report.
type repoTree struct {
	ignoreFile bool
	ignored    []string // files with comments that turn checks off
	remote     []string // files that call a module from outside the directory
	unpinned   bool
	manifests  []manifest        // files that declare dependencies
	locked     map[manifest]bool // the ecosystem and directory of each lock file
	partial    bool              // some of the tree was not read
}

var ignoreComment = regexp.MustCompile(`(#|//|/\*|<!--).*\b(trivy|tfsec):ignore:`)

// A manifest says what is wanted and a lock file what is installed. Trivy reads
// the second.
var (
	manifestFiles = map[string]string{
		"package.json": "npm", "Gemfile": "Ruby", "Cargo.toml": "Rust", "composer.json": "PHP",
		"Pipfile": "Python", "pyproject.toml": "Python", "build.gradle": "Gradle", "build.gradle.kts": "Gradle",
		"build.sbt": "Scala", "mix.exs": "Elixir", "pubspec.yaml": "Dart", "Package.swift": "Swift",
	}
	lockFiles = map[string]string{
		"package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm", "bun.lock": "npm",
		"Gemfile.lock": "Ruby", "Cargo.lock": "Rust", "composer.lock": "PHP",
		"Pipfile.lock": "Python", "poetry.lock": "Python", "uv.lock": "Python", "requirements.txt": "Python",
		"gradle.lockfile": "Gradle", "packages.lock.json": ".NET", "packages.config": ".NET",
		"build.sbt.lock": "Scala", "mix.lock": "Elixir", "pubspec.lock": "Dart", "Package.resolved": "Swift",
	}
)

// manifest names a file of one ecosystem, or, as a key of the lock files, the
// directory that holds one.
type manifest struct{ ecosystem, name string }

// declares reports which ecosystem a file declares dependencies of, or "".
// Project files that often hold none are read to see whether they do.
func declares(f rootFiles, name string) string {
	base := path.Base(name)
	eco, word := manifestFiles[base], ""
	switch path.Ext(base) {
	case ".csproj", ".fsproj", ".vbproj":
		eco, word = ".NET", "PackageReference"
	}
	if eco == "Gradle" {
		word = "dependencies"
	}
	if eco != "" && word != "" {
		if data, err := f.read(name, maxTextFile); err == nil && !bytes.Contains(data, []byte(word)) {
			return ""
		}
	}
	return eco
}

// scannedText reports whether Trivy would obey an ignore comment in the file.
func scannedText(name string) bool {
	lower := strings.ToLower(name)
	switch path.Ext(lower) {
	case ".tf", ".tfvars", ".yaml", ".yml", ".json", ".tpl", ".dockerfile", ".bicep", ".toml":
		return true
	}
	return strings.HasPrefix(lower, "dockerfile") || strings.HasPrefix(lower, "containerfile")
}

func readTree(f rootFiles) repoTree {
	t := repoTree{locked: map[manifest]bool{}}
	for _, name := range []string{".trivyignore", ".trivyignore.yaml"} {
		ok, _ := f.present(name)
		t.ignoreFile = t.ignoreFile || ok
	}
	entries, size := 0, 0
	// WalkDir does not follow links.
	fs.WalkDir(f.root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			t.partial = true
			return nil
		}
		entries++
		if entries > maxTreeEntries || size > maxTreeBytes {
			t.partial = true
			return fs.SkipAll
		}
		base := path.Base(name)
		if d.IsDir() {
			if base == ".git" || base == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		// Trivy reads regular files only, so a link is neither.
		if !d.Type().IsRegular() {
			return nil
		}
		if eco := declares(f, name); eco != "" {
			t.manifests = append(t.manifests, manifest{eco, name})
		}
		if eco, ok := lockFiles[base]; ok {
			t.locked[manifest{eco, path.Dir(name)}] = true
		}
		if !scannedText(base) {
			return nil
		}
		data, err := f.read(name, maxTextFile)
		if err != nil {
			t.partial = true
			return nil
		}
		size += len(data)
		if ignoreComment.Match(data) {
			t.ignored = append(t.ignored, short(name, 200))
		}
		if strings.HasSuffix(base, ".tf") {
			remote, unpinned := moduleSources(string(data))
			if remote {
				t.remote = append(t.remote, short(name, 200))
			}
			t.unpinned = t.unpinned || unpinned
		}
		return nil
	})
	return t
}

// unlocked names the manifests with no lock file of their ecosystem in their
// own directory or above it, where the lock file of a workspace is.
func (t repoTree) unlocked() []string {
	covered := func(m manifest) bool {
		for dir := path.Dir(m.name); ; dir = path.Dir(dir) {
			if t.locked[manifest{m.ecosystem, dir}] {
				return true
			}
			if dir == "." {
				return false
			}
		}
	}
	var out []string
	for _, m := range t.manifests {
		if !covered(m) {
			out = append(out, m.ecosystem+" ("+short(m.name, 200)+")")
		}
	}
	slices.Sort(out)
	return out
}

var (
	moduleBlock   = regexp.MustCompile(`^\s*module\s+"[^"]*"\s*\{`)
	moduleSetting = regexp.MustCompile(`^\s*(source|version)\s*=\s*"([^"]*)"`)
)

// moduleSources reports whether a Terraform file calls a module that Trivy
// would download, and whether one of those has no fixed version. Braces are
// counted line by line, which is how Terraform is formatted.
func moduleSources(text string) (remote, unpinned bool) {
	depth, inside := 0, false
	source, version := "", ""
	lines := bufio.NewScanner(io.LimitReader(strings.NewReader(text), maxTextFile))
	lines.Buffer(nil, maxTextFile+1)
	for lines.Scan() {
		line := lines.Text()
		if !inside {
			if !moduleBlock.MatchString(line) {
				continue
			}
			inside, depth, source, version = true, 0, "", ""
			// A block on one line.
			line = moduleBlock.ReplaceAllString(line, "{\n")
			line = strings.TrimPrefix(line, "{\n")
			depth = 1
		}
		if m := moduleSetting.FindStringSubmatch(line); m != nil && depth == 1 {
			if m[1] == "source" {
				source = m[2]
			} else {
				version = m[2]
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth > 0 {
			continue
		}
		inside = false
		if source == "" || strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../") {
			continue
		}
		remote = true
		// A registry module is fixed by "version", everything else by "ref".
		unpinned = unpinned || version == "" && !strings.Contains(source, "?ref=") && !strings.Contains(source, "&ref=")
	}
	return remote, unpinned
}
