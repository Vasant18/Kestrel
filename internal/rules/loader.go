// Package rules loads and checks Kestrel's detection rules.
package rules

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/Vasant18/Kestrel/internal/model"
)

//go:embed default_rules.yaml
var defaultRules []byte

const maxFileSize = 1 << 20

type Set struct {
	Static  []StaticRule  `yaml:"static_rules"`
	Runtime []RuntimeRule `yaml:"runtime_rules"`
}

type StaticRule struct {
	ID         string     `yaml:"id"`
	Severity   string     `yaml:"severity"`
	Title      string     `yaml:"title"`
	Conditions Conditions `yaml:"conditions"`
}

// Conditions that are set must all hold for a container.
type Conditions struct {
	InternetExposed *bool  `yaml:"internet_exposed"`
	IsRoot          *bool  `yaml:"is_root"`
	Privileged      *bool  `yaml:"privileged"`
	SensitiveMount  *bool  `yaml:"sensitive_mount"`
	HasSecret       *bool  `yaml:"has_secret"`
	MinCVESeverity  string `yaml:"min_cve_severity"`
}

type RuntimeRule struct {
	ID            string   `yaml:"id"`
	Severity      string   `yaml:"severity"`
	Title         string   `yaml:"title"`
	MatchBinaries []string `yaml:"match_binaries"`
}

var ruleID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// Load reads a rules file. An empty path loads the built-in rules.
func Load(file string) (*Set, error) {
	if file == "" {
		return Parse(defaultRules)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("rules: %s is larger than 1 MiB", file)
	}
	return Parse(data)
}

// Parse reads rules and refuses anything it would otherwise ignore.
func Parse(data []byte) (*Set, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var s Set
	if err := dec.Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("rules: the file holds no rules")
		}
		return nil, fmt.Errorf("rules: %w", err)
	}
	if err := dec.Decode(new(Set)); !errors.Is(err, io.EOF) {
		return nil, errors.New("rules: only one YAML document is allowed")
	}
	if err := s.check(); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return &s, nil
}

func (s *Set) check() error {
	if len(s.Static) == 0 && len(s.Runtime) == 0 {
		return errors.New("the file holds no rules")
	}
	seen := map[string]bool{}
	common := func(id, severity, title string) error {
		switch {
		case !ruleID.MatchString(id):
			return fmt.Errorf("rule id %q: use letters, digits, '-' or '_'", id)
		case seen[id]:
			return fmt.Errorf("rule %s is defined twice", id)
		case model.SeverityRank(severity) == 0:
			return fmt.Errorf("rule %s: severity %q is not CRITICAL, HIGH, MEDIUM or LOW", id, severity)
		case title == "":
			return fmt.Errorf("rule %s: title is missing", id)
		}
		seen[id] = true
		return nil
	}
	for _, r := range s.Static {
		if err := common(r.ID, r.Severity, r.Title); err != nil {
			return err
		}
		c := r.Conditions
		set := 0
		for _, b := range []*bool{c.InternetExposed, c.IsRoot, c.Privileged, c.SensitiveMount, c.HasSecret} {
			if b == nil {
				continue
			}
			if !*b {
				return fmt.Errorf("rule %s: a condition can only be true; remove it to ignore it", r.ID)
			}
			set++
		}
		if c.MinCVESeverity != "" {
			if model.SeverityRank(c.MinCVESeverity) == 0 {
				return fmt.Errorf("rule %s: min_cve_severity %q is not a severity", r.ID, c.MinCVESeverity)
			}
			set++
		}
		if set == 0 {
			return fmt.Errorf("rule %s has no conditions", r.ID)
		}
	}
	for _, r := range s.Runtime {
		if err := common(r.ID, r.Severity, r.Title); err != nil {
			return err
		}
		if len(r.MatchBinaries) == 0 {
			return fmt.Errorf("rule %s: match_binaries is empty", r.ID)
		}
		for _, b := range r.MatchBinaries {
			if b == "" || path.Base(b) != b {
				return fmt.Errorf("rule %s: %q is not a program name", r.ID, b)
			}
		}
	}
	return nil
}

// Match returns the runtime rules that name the file run or the process name.
func (s *Set) Match(filename, comm string) []RuntimeRule {
	base := path.Base(filename)
	var out []RuntimeRule
	for _, r := range s.Runtime {
		if slices.Contains(r.MatchBinaries, base) || slices.Contains(r.MatchBinaries, comm) {
			out = append(out, r)
		}
	}
	return out
}
