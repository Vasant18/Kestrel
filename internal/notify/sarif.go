package notify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// SARIF writes findings as a SARIF 2.1.0 log.
//
// Code scanning services require a file location. A finding about code has one.
// Any other is about a running container or a resource, so the location is the
// name containers/<name> or resources/<type>/<name>, and its description says so.
type SARIF struct {
	W      io.Writer
	Labels map[string]string // node id to label; gives names
	// Properties of nodes by id. A finding about a node with a file and a line
	// is located there.
	Properties map[string]map[string]any
	Warnings   []string
	// Complete must be set when everything could be judged.
	Complete bool
	Version  string // Kestrel's version
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver sarifDriver `json:"driver"`
	} `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string        `json:"id"`
	ShortDescription sarifMessage  `json:"shortDescription"`
	Help             *sarifMessage `json:"help,omitempty"`
	Configuration    struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		Tags             []string            `json:"tags"`
		SecuritySeverity string              `json:"security-severity"`
		Controls         map[string][]string `json:"controls,omitempty"`
	} `json:"properties"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifMessage       `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI         string        `json:"uri"`
			Description *sarifMessage `json:"description,omitempty"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// linkEscape stops hostile text being read as a link in a SARIF message.
var linkEscape = strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`)

func sarifText(s string) sarifMessage {
	return sarifMessage{Text: linkEscape.Replace(clean(s, maxText))}
}

func sarifLevel(severity string) (level, score string) {
	switch severity {
	case model.SeverityCritical:
		return "error", "9.5"
	case model.SeverityHigh:
		return "error", "8.0"
	case model.SeverityLow:
		return "note", "2.0"
	}
	return "warning", "5.5"
}

func (s *SARIF) container(f model.Finding) string {
	for _, id := range f.Path {
		if cid := model.ContainerIDFromNode(id); cid != "" {
			if label := s.Labels[id]; label != "" {
				return clean(label, maxName)
			}
			return clean(model.ShortID(cid), maxName)
		}
	}
	// A finding id is <rule id>:<short container id>.
	_, short, _ := strings.Cut(f.ID, ":")
	if short == "" {
		return "unknown"
	}
	return clean(short, maxName)
}

// uriSegment is one part of a relative reference. A colon would make the first
// part read as a scheme.
func uriSegment(name string) string {
	segment := strings.ReplaceAll(url.PathEscape(name), ":", "%3A")
	if segment == "" || segment == "." || segment == ".." {
		return "unknown"
	}
	return segment
}

// filePath turns a path inside a repository into a reference that stays inside
// it, or "" when nothing is left.
func filePath(file string) string {
	var parts []string
	for _, part := range strings.FieldsFunc(file, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part != "." && part != ".." {
			parts = append(parts, uriSegment(part))
		}
	}
	return strings.Join(parts, "/")
}

// isContainer reports whether a finding is about a running container. Findings
// of older scans do not say what they are about.
func isContainer(f model.Finding) bool {
	if f.ResourceType != "" {
		return f.ResourceType == model.NodeContainer
	}
	return f.Resource == "" || model.ContainerIDFromNode(f.Resource) != ""
}

// location says where a finding is, and gives the text that identifies the
// place across scans.
func (s *SARIF) location(f model.Finding) (sarifLocation, string) {
	resource := f.Resource
	if resource == "" && len(f.Path) == 1 {
		resource = f.Path[0]
	}
	var loc sarifLocation
	physical := &loc.PhysicalLocation

	node := s.Properties[resource]
	if file := filePath(model.String(node, model.PropFile)); file != "" {
		physical.ArtifactLocation.URI = file
		line, _ := model.Number(node, model.PropLine)
		physical.Region.StartLine = max(int(line), 1)
		name := clean(cmp.Or(f.ResourceLabel, s.Labels[resource], resource), maxName)
		loc.LogicalLocations = []sarifLogical{{Name: name, FullyQualifiedName: clean(resource, maxPath), Kind: "resource"}}
		return loc, f.ID
	}

	physical.Region.StartLine = 1
	if isContainer(f) {
		name := s.container(f)
		physical.ArtifactLocation.URI = "containers/" + uriSegment(name)
		physical.ArtifactLocation.Description = &sarifMessage{Text: "A running container, not a file."}
		loc.LogicalLocations = []sarifLogical{{Name: name, FullyQualifiedName: "container:" + name, Kind: "resource"}}
		// The name, so that recreating a container does not open a new alert.
		return loc, name
	}
	name := clean(cmp.Or(f.ResourceLabel, s.Labels[resource], resource, f.ID), maxName)
	kind := strings.ToLower(string(f.ResourceType))
	physical.ArtifactLocation.URI = "resources/" + uriSegment(cmp.Or(kind, "resource")) + "/" + uriSegment(name)
	physical.ArtifactLocation.Description = &sarifMessage{Text: "A resource of a cloud or a cluster, not a file."}
	loc.LogicalLocations = []sarifLogical{{Name: name, FullyQualifiedName: clean(cmp.Or(resource, name), maxPath), Kind: "resource"}}
	return loc, f.ID
}

// sarifRuleOf describes a rule by the first of its findings, which is one of the
// worst.
func sarifRuleOf(id string, f model.Finding) sarifRule {
	level, score := sarifLevel(f.Severity)
	r := sarifRule{ID: id, ShortDescription: sarifText(f.Title)}
	if f.Fix != "" {
		help := sarifText(f.Fix)
		r.Help = &help
	}
	r.Configuration.Level = level
	r.Properties.SecuritySeverity = score
	tags := []string{"security"}
	if f.Category != "" {
		tags = append(tags, clean(f.Category, 32))
	}
	for _, framework := range slices.Sorted(maps.Keys(f.Controls)) {
		if r.Properties.Controls == nil {
			r.Properties.Controls = map[string][]string{}
		}
		name := clean(framework, 64)
		for _, control := range f.Controls[framework] {
			r.Properties.Controls[name] = append(r.Properties.Controls[name], clean(control, 64))
			tags = append(tags, name+"/"+clean(control, 64))
		}
	}
	// Code scanning services refuse a rule with many tags.
	r.Properties.Tags = tags[:min(len(tags), maxTags)]
	return r
}

const maxTags = 20

func (s *SARIF) SendFindings(_ context.Context, findings []model.Finding) error {
	run := sarifRun{Results: []sarifResult{}}
	run.Tool.Driver = sarifDriver{
		Name:           "Kestrel",
		Version:        s.Version,
		InformationURI: "https://github.com/Vasant18/Kestrel",
		Rules:          []sarifRule{},
	}
	inv := sarifInvocation{ExecutionSuccessful: s.Complete}
	for _, w := range s.Warnings {
		inv.Notifications = append(inv.Notifications, sarifNotification{Level: "warning", Message: sarifText(w)})
	}
	if !s.Complete && len(s.Warnings) == 0 {
		inv.Notifications = append(inv.Notifications, sarifNotification{Level: "warning", Message: sarifText("The scan was incomplete.")})
	}
	run.Invocations = []sarifInvocation{inv}

	index := map[string]int{}
	for _, f := range findings {
		level, _ := sarifLevel(f.Severity)
		ruleID := clean(f.RuleID, 32)
		i, ok := index[ruleID]
		if !ok {
			i = len(run.Tool.Driver.Rules)
			index[ruleID] = i
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleOf(ruleID, f))
		}

		loc, place := s.location(f)
		text := cmp.Or(f.Description, f.Title)
		if f.Conditional {
			text += " This holds only if a policy condition that Kestrel can not judge is met."
		}
		sum := sha256.Sum256([]byte(ruleID + "\x00" + place))
		result := sarifResult{
			RuleID:    ruleID,
			RuleIndex: i,
			Level:     level,
			Message:   sarifText(text),
			Locations: []sarifLocation{loc},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(sum[:16]),
				"kestrelFindingId/v1":     clean(f.ID, maxName),
			},
		}
		if f.Accepted != "" {
			result.Suppressions = []sarifSuppression{{Kind: "external", Justification: clean(f.Accepted, maxText)}}
		}
		if f.Conditional {
			result.Properties = map[string]any{"conditional": true}
		}
		run.Results = append(run.Results, result)
	}

	data, err := encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}, true)
	if err != nil {
		return err
	}
	_, err = s.W.Write(append(data, '\n'))
	return err
}

// SendAlert fails: a SARIF log describes a scan, not events as they happen.
func (s *SARIF) SendAlert(context.Context, model.EnrichedAlert) error {
	return errors.New("sarif output does not carry runtime alerts")
}
