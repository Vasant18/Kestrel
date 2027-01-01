package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
)

// Kestrel keeps at most this many misconfigurations and secrets of one
// repository.
const maxCodeFindings = 10_000

// Code reads the dependencies, the infrastructure code and the secrets of a
// directory of source code.
type Code struct {
	dir  string
	opts TrivyOptions
}

func NewCode(dir string, opts TrivyOptions) (*Code, error) {
	abs, err := filepath.Abs(dir)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return nil, fmt.Errorf("code: %w", err)
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("code: %s is not a directory", short(dir, 200))
	}
	return &Code{dir: abs, opts: opts.filled()}, nil
}

// codeScan is one run of the collector.
type codeScan struct {
	f        rootFiles
	repo     string
	node     string
	b        *model.Builder
	warnings []string
	unlocked bool // dependencies are declared that no lock file lists
}

func (c *Code) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	root, err := os.OpenRoot(c.dir)
	if err != nil {
		return nil, fmt.Errorf("code: %w", err)
	}
	defer root.Close()
	s := &codeScan{f: rootFiles{root}, b: model.NewBuilder()}

	remote, warning := repositoryRemote(s.f)
	if warning != "" {
		s.warnings = append(s.warnings, warning)
	}
	base := short(filepath.Base(c.dir), 100)
	s.repo = remote
	if s.repo == "" {
		// Without an address the directory is told apart by where it is. The
		// name can not be mistaken for an address: those start with a host.
		s.repo = "local/" + strings.ToLower(base) + "-" + hashID(c.dir)[:8]
	}
	source := model.Source{Kind: model.SourceCode, ID: s.repo, Label: s.repo}
	if remote == "" {
		source.Label = base
	}
	s.node = model.RepositoryNodeID(s.repo)
	s.b.Add(model.Node{ID: s.node, Type: model.NodeRepository, Label: source.Label, Properties: map[string]any{
		model.PropProvider: model.SourceCode,
	}})

	s.tree()
	if err := s.trivy(ctx, c); err != nil {
		return nil, err
	}
	return s.b.Scan(source, at, s.warnings), nil
}

// tree records what the repository keeps out of Trivy's report.
func (s *codeScan) tree() {
	t := readTree(s.f)
	// Nothing found in a tree that was not all read does not mean there is none.
	if len(t.ignored) > 0 || !t.partial {
		s.b.Set(s.node, model.PropSuppressedChecks, len(t.ignored) > 0)
	}
	if t.unpinned || !t.partial {
		s.b.Set(s.node, model.PropUnpinnedModules, t.unpinned)
	}
	if len(t.ignored) > 0 {
		s.warnings = append(s.warnings, "comments turn Trivy checks off, and what they switch off is not reported, in: "+some(t.ignored))
	}
	if t.ignoreFile {
		s.warnings = append(s.warnings, "the repository has a .trivyignore file; Kestrel does not apply it, so what it lists is still reported")
	}
	if len(t.remote) > 0 {
		s.warnings = append(s.warnings, "Terraform modules from outside the directory are downloaded while scanning, which contacts the hosts the code names; they are called from: "+some(t.remote))
	}
	if unlocked := t.unlocked(); len(unlocked) > 0 {
		s.unlocked = true
		s.warnings = append(s.warnings, "dependencies declared without a lock file were not checked: "+some(unlocked))
	}
	if t.partial {
		s.warnings = append(s.warnings, "part of the directory could not be read for ignore comments, modules and lock files")
	}
}

// codeEnvironment is what Trivy gets when it reads code. The code can name
// Terraform modules to download, from any host and through git, Mercurial or a
// cloud's API, so Trivy gets an empty home and nothing that would sign those
// requests. OpenSSH looks for keys and settings in the account's home directory
// whatever HOME says, so ssh is not to be had at all.
func codeEnvironment(run *runner) ([]string, error) {
	// Found before the real one by whatever calls ssh by name.
	if err := os.WriteFile(filepath.Join(run.dir("bin"), "ssh"), []byte("#!/bin/sh\nexit 255\n"), 0o700); err != nil {
		return nil, fmt.Errorf("a directory for Trivy: %w", err)
	}
	path := run.dir("bin")
	var env []string
	for _, e := range environment(baseVariables) {
		name, value, _ := strings.Cut(e, "=")
		switch name {
		case "PATH":
			path += string(os.PathListSeparator) + value
		case "HOME", "TMPDIR", "XDG_CACHE_HOME", "TRIVY_CACHE_DIR":
		default:
			env = append(env, e)
		}
	}
	// The databases stay where Trivy keeps them for this user.
	cache := os.Getenv("TRIVY_CACHE_DIR")
	if cache == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			cache = filepath.Join(dir, "trivy")
		}
	}
	if abs, err := filepath.Abs(cache); err == nil && cache != "" {
		env = append(env, "TRIVY_CACHE_DIR="+abs)
	}
	return append(env,
		"PATH="+path, "HOME="+run.dir("home"), "TMPDIR="+run.dir("tmp"),
		// git takes https only, and no settings or saved logins of anyone's.
		"GIT_ALLOW_PROTOCOL=https", "GIT_SSH_COMMAND=false", "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull,
		// An empty helper clears any that git was built to use.
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=",
		"HGRCPATH=",
		// A cloud machine's own identity is not for these requests either.
		"AWS_EC2_METADATA_DISABLED=true", "GCE_METADATA_HOST=127.0.0.1:1",
	), nil
}

// trivy runs Trivy over the directory. A failure is a warning: what was read of
// the repository still stands.
func (s *codeScan) trivy(ctx context.Context, c *Code) error {
	repo, _ := s.b.Node(s.node)
	nodes := []model.Node{repo}
	scanners := "vuln,misconfig,secret"
	if c.opts.Skip {
		mark(nodes, model.CVEScanSkipped, "")
		scanners = "misconfig,secret"
	}
	run, err := newRunner(c.opts)
	if errors.Is(err, errNoTrivy) {
		if !c.opts.Skip {
			mark(nodes, model.CVEScanUnavailable, "Trivy was not found")
		}
		s.warnings = append(s.warnings, fmt.Sprintf("the code was not checked: Trivy was not found (%s). Install Trivy and put it on PATH, or name it with --trivy.", short(c.opts.Path, 200)))
		return nil
	}
	if err != nil {
		return err
	}
	defer run.close()

	// --debug is the only level at which Trivy says what it could not read.
	own := []string{"--debug", "--no-progress", "--scanners", scanners}
	log := &trivyLog{}
	env, err := codeEnvironment(run)
	if err != nil {
		return err
	}
	data, err := run.run(ctx, env, log, run.args("fs", own, c.dir)...)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var r *report
	if err == nil {
		r, err = decodeReport(data)
	}
	s.warnings = append(s.warnings, log.warnings("the directory")...)
	if err != nil {
		if !c.opts.Skip {
			mark(nodes, model.CVEScanFailed, err.Error())
		}
		s.warnings = append(s.warnings, fmt.Sprintf("the code was not checked: %s", err))
		return nil
	}
	s.results(r, !c.opts.Skip, log.lostFiles())
	return nil
}

// kinds of infrastructure code, as the rules tell them apart.
func codeCategory(trivyType string) string {
	switch trivyType {
	case "kubernetes", "helm":
		return "kubernetes"
	case "dockerfile":
		return "dockerfile"
	}
	return "infrastructure"
}

func (s *codeScan) results(r *report, vulnerabilities, lost bool) {
	repo, _ := s.b.Node(s.node)
	seen := map[[4]string]bool{}
	critical, high, kept, dropped := 0, 0, 0, 0
	// room reports whether one more finding can be kept.
	room := func() bool {
		if kept >= maxCodeFindings {
			dropped++
			return false
		}
		kept++
		return true
	}
	for _, result := range r.Results {
		file := short(result.Target, 300)
		for _, v := range result.Vulnerabilities {
			key := [4]string{v.ID, v.Package, v.Version, file}
			if seen[key] {
				continue
			}
			seen[key] = true
			switch v.Severity {
			case model.SeverityCritical:
				critical++
			case model.SeverityHigh:
				high++
			}
			s.b.Link(s.node, model.EdgeHasCVE, addCVE(s.b, v), map[string]any{
				model.PropSeverity:     v.Severity,
				model.PropPackage:      v.Package,
				model.PropVersion:      v.Version,
				model.PropFixedVersion: v.FixedVersion,
				model.PropFile:         file,
			})
		}
		for _, m := range result.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			check, line := short(m.ID, 64), max(m.Cause.StartLine, 0)
			id := model.ResourceID(model.NodeCodeIssue, model.SourceCode, fmt.Sprintf("%s/%s:%s:%d", s.repo, file, check, line))
			if _, known := s.b.Node(id); known || !room() {
				continue
			}
			title := short(m.Title, 200)
			props := map[string]any{
				model.PropProvider:   model.SourceCode,
				model.PropSeverity:   severity(m.Severity),
				model.PropTitle:      title,
				model.PropCategory:   codeCategory(result.Type),
				model.PropNativeType: check,
				model.PropFile:       file,
			}
			if line > 0 {
				props[model.PropLine] = line
			}
			s.b.Add(model.Node{ID: id, Type: model.NodeCodeIssue, Label: at(title, file, line), Properties: props})
			s.b.Link(s.node, model.EdgeHasIssue, id, nil)
		}
		for _, secret := range result.Secrets {
			rule, line := short(secret.Rule, 64), max(secret.StartLine, 0)
			id := model.SecretNodeID(s.node, file+":"+strconv.Itoa(line)+":"+rule)
			if _, known := s.b.Node(id); known || !room() {
				continue
			}
			title := short(secret.Title, 200)
			props := map[string]any{
				model.PropProvider: model.SourceCode,
				model.PropSeverity: severity(secret.Severity),
				model.PropTitle:    title,
				model.PropCategory: short(secret.Category, 100),
				model.PropFile:     file,
			}
			if line > 0 {
				props[model.PropLine] = line
			}
			if secret.Category == "AWS" {
				if key := s.keyID(result.Target, secret.StartLine, secret.EndLine); key != "" {
					props[model.PropKeyID] = key
				}
			}
			s.b.Add(model.Node{ID: id, Type: model.NodeSecret, Label: at(title, file, line), Properties: props})
			s.b.Link(s.node, model.EdgeHasSecret, id, nil)
		}
	}
	if dropped > 0 {
		s.warnings = append(s.warnings, fmt.Sprintf("the repository has more than %d misconfigurations and secrets; %d are left out", maxCodeFindings, dropped))
	}
	if !vulnerabilities {
		return
	}
	missed := ""
	switch {
	case lost:
		missed = "Trivy could not read some of the files"
	case s.unlocked:
		missed = "dependencies are declared without a lock file"
	}
	if missed == "" {
		mark([]model.Node{repo}, model.CVEScanOK, "")
	} else {
		mark([]model.Node{repo}, model.CVEScanFailed, missed)
	}
	// What was found counts either way; none found counts only when everything
	// was checked.
	if missed == "" || critical > 0 {
		s.b.Set(s.node, model.PropCriticalCVEs, critical)
	}
	if missed == "" || high > 0 {
		s.b.Set(s.node, model.PropHighCVEs, high)
	}
}

func at(title, file string, line int) string {
	if line > 0 {
		file += ":" + strconv.Itoa(line)
	}
	return short(title+" ("+file+")", 300)
}

// keyID returns the public id of the access key on the lines of a secret. Trivy
// masks what it finds, so the lines are read again; only the id leaves them.
func (s *codeScan) keyID(file string, first, last int) string {
	data, err := s.f.read(file, 8<<20)
	if err != nil {
		return ""
	}
	defer clear(data)
	lines := strings.Split(string(data), "\n")
	if first < 1 || first > len(lines) {
		return ""
	}
	last = min(max(last, first), len(lines), first+50)
	return classify.KeyID(strings.Join(lines[first-1:last], "\n"))
}
