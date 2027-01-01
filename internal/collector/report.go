package collector

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The parts of a Trivy report that are used. What is not declared here is
// dropped while parsing. That matters for the text of a secret, for the source
// lines and messages of a misconfiguration and for the history of an image,
// which can all hold secrets.
type report struct {
	SchemaVersion int `json:"SchemaVersion"`
	Metadata      struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			EOSL   bool   `json:"EOSL"`
		} `json:"OS"`
		ImageID     string   `json:"ImageID"`
		RepoDigests []string `json:"RepoDigests"`
		ImageConfig *struct {
			Config *struct {
				User   string            `json:"User"`
				Env    []string          `json:"Env"`
				Labels map[string]string `json:"Labels"`
			} `json:"config"`
		} `json:"ImageConfig"`
	} `json:"Metadata"`
	Results []struct {
		Target   string `json:"Target"`
		Class    string `json:"Class"`
		Type     string `json:"Type"`
		Packages []struct {
			Name string `json:"Name"`
		} `json:"Packages"`
		Vulnerabilities   []vulnerability    `json:"Vulnerabilities"`
		Misconfigurations []misconfiguration `json:"Misconfigurations"`
		Secrets           []foundSecret      `json:"Secrets"`
	} `json:"Results"`
}

type vulnerability struct {
	ID           string `json:"VulnerabilityID"`
	Package      string `json:"PkgName"`
	Version      string `json:"InstalledVersion"`
	FixedVersion string `json:"FixedVersion"`
	Severity     string `json:"Severity"`
	Title        string `json:"Title"`
}

type misconfiguration struct {
	ID       string `json:"ID"`
	Title    string `json:"Title"`
	Severity string `json:"Severity"`
	Status   string `json:"Status"`
	Cause    struct {
		StartLine int `json:"StartLine"`
		EndLine   int `json:"EndLine"`
	} `json:"CauseMetadata"`
}

type foundSecret struct {
	Rule      string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
}

// severity returns one of the known severities.
func severity(s string) string {
	if s = strings.ToUpper(s); model.SeverityRank(s) > 0 {
		return s
	}
	return model.SeverityUnknown
}

// decodeReport reads Trivy's output, bounds its text and forgets the bytes.
func decodeReport(data []byte) (*report, error) {
	defer clear(data)
	var r report
	if err := json.Unmarshal(data, &r); err != nil || r.SchemaVersion != 2 {
		return nil, errors.New("Trivy's output is not a report this version understands")
	}
	for i := range r.Results {
		for j := range r.Results[i].Vulnerabilities {
			v := &r.Results[i].Vulnerabilities[j]
			v.ID = short(v.ID, 64)
			if v.ID == "" {
				return nil, errors.New("Trivy reported a vulnerability without an id")
			}
			v.Severity = severity(v.Severity)
			v.Package = short(v.Package, 200)
			v.Version = short(v.Version, 100)
			v.FixedVersion = short(v.FixedVersion, 100)
			v.Title = short(v.Title, 200)
		}
	}
	return &r, nil
}

// packageResult is what a report says about the installed packages of an image
// or a machine.
type packageResult struct {
	vulns []vulnerability
	// unchecked says which packages Trivy did not look at, and ended names an
	// operating system whose newer advisories are not published.
	unchecked, ended string
	// partial says which files were left out, in a system that was checked.
	partial string
	// noSystem: what the system's own packages hold is not known.
	noSystem bool
	system   string // "debian 12.11", or ""
}

func (r *report) packages() (packageResult, error) {
	var res packageResult
	// A supported image yields a result even when it has no vulnerabilities.
	if len(r.Results) == 0 {
		return res, errors.New("Trivy found nothing it could check")
	}
	checked := false
	for _, one := range r.Results {
		checked = checked || one.Class == "os-pkgs"
		res.vulns = append(res.vulns, one.Vulnerabilities...)
	}
	system := r.Metadata.OS
	if system == nil {
		res.noSystem = true
		return res, nil
	}
	res.system = short(system.Family+" "+system.Name, 100)
	if !checked {
		res.unchecked = "the packages of its operating system (" + res.system + ") were not checked"
	}
	if system.EOSL {
		res.ended = res.system
	}
	return res, nil
}

// readPackages turns the outcome of one run into what it says about the
// installed packages, with what Trivy logged that it left out.
func readPackages(data []byte, err error, log *trivyLog) (packageResult, *report, error) {
	if err != nil {
		return packageResult{}, nil, err
	}
	r, err := decodeReport(data)
	if err != nil {
		return packageResult{}, nil, err
	}
	res, err := r.packages()
	if err != nil {
		return res, r, err
	}
	// Trivy names the operating system even when it could not read the list of
	// its packages, and then finds nothing wrong with them. Every system that
	// has a list has something on it.
	if res.unchecked == "" && res.system != "" && (log.noPackages || !r.listsPackages()) {
		res.unchecked = "no installed packages were listed for " + res.system + ": its package database is missing or could not be read"
	}
	res.partial = strings.Join(log.warnings("it"), "; ")
	return res, r, nil
}

func (r *report) listsPackages() bool {
	for _, one := range r.Results {
		if one.Class == "os-pkgs" && len(one.Packages)+len(one.Vulnerabilities) > 0 {
			return true
		}
	}
	return false
}

// facts sets what the report says about the operating system of a node.
func (p packageResult) facts(b *model.Builder, id string) {
	if p.system == "" {
		return
	}
	b.Set(id, model.PropOS, p.system)
	// An operating system that was not checked may also be one whose support
	// dates Trivy does not know.
	if p.unchecked == "" {
		b.Set(id, model.PropEndOfLife, p.ended != "")
	}
}

func addVulnerabilities(b *model.Builder, node string, vulns []vulnerability) {
	seen := map[[3]string]bool{}
	for _, v := range vulns {
		key := [3]string{v.ID, v.Package, v.Version}
		if seen[key] {
			continue
		}
		seen[key] = true
		b.Link(node, model.EdgeHasCVE, addCVE(b, v), map[string]any{
			model.PropSeverity:     v.Severity,
			model.PropPackage:      v.Package,
			model.PropVersion:      v.Version,
			model.PropFixedVersion: v.FixedVersion,
		})
	}
}

// addCVE adds the node of an advisory and returns its id. It keeps the worst
// severity any package was given.
func addCVE(b *model.Builder, v vulnerability) string {
	id := model.CVENodeID(v.ID)
	if known, ok := b.Node(id); !ok {
		b.Add(model.Node{ID: id, Type: model.NodeCVE, Label: v.ID, Properties: map[string]any{
			model.PropSeverity: v.Severity,
			model.PropTitle:    v.Title,
		}})
	} else if model.SeverityRank(v.Severity) > model.SeverityRank(model.String(known.Properties, model.PropSeverity)) {
		b.Set(id, model.PropSeverity, v.Severity)
	}
	return id
}
