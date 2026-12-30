package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

// SARIF writes findings as a SARIF 2.1.0 log.
//
// Code scanning services require a file location. A finding is about a running
// container and not a file, so the location is the name containers/<name>, and
// its description says so.
type SARIF struct {
	W        io.Writer
	Labels   map[string]string // node id to label; gives container names
	Warnings []string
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
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	Configuration    struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		Tags             []string `json:"tags"`
		SecuritySeverity string   `json:"security-severity"`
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
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI         string       `json:"uri"`
			Description sarifMessage `json:"description"`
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
	run.Invocations = []sarifInvocation{inv}

	index := map[string]int{}
	for _, f := range findings {
		level, score := sarifLevel(f.Severity)
		ruleID := clean(f.RuleID, 32)
		i, ok := index[ruleID]
		if !ok {
			i = len(run.Tool.Driver.Rules)
			index[ruleID] = i
			r := sarifRule{ID: ruleID, ShortDescription: sarifText(f.Title)}
			r.Configuration.Level = level
			r.Properties.Tags = []string{"security"}
			r.Properties.SecuritySeverity = score
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
		}

		name := s.container(f)
		segment := url.PathEscape(name)
		if segment == "." || segment == ".." {
			segment = "unknown"
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = "containers/" + segment
		loc.PhysicalLocation.ArtifactLocation.Description = sarifMessage{Text: "A running container, not a file."}
		loc.PhysicalLocation.Region.StartLine = 1
		loc.LogicalLocations = []sarifLogical{{Name: name, FullyQualifiedName: "container:" + name, Kind: "resource"}}

		text := f.Description
		if text == "" {
			text = f.Title
		}
		// Rule and container name, so that recreating a container does not
		// open a new alert.
		sum := sha256.Sum256([]byte(ruleID + "\x00" + name))
		run.Results = append(run.Results, sarifResult{
			RuleID:              ruleID,
			RuleIndex:           i,
			Level:               level,
			Message:             sarifText(text),
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"primaryLocationLineHash": hex.EncodeToString(sum[:16])},
		})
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
