package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	containerID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// Text an attacker might put in a name, a path or a message.
	hostile = "x\x1b[2J\x07\u009b\u202e\u200b\u2028\x7f\ny<!channel> @everyone [click](http://evil.example)"
)

func hostileFindings() ([]model.Finding, map[string]string) {
	node := model.ContainerNodeID(containerID)
	return []model.Finding{{
		ID:          "TOXIC-002:" + model.ShortID(containerID),
		RuleID:      "TOXIC-002",
		Severity:    model.SeverityCritical,
		Title:       hostile,
		Description: hostile,
		Path:        []string{model.InternetID, node, model.HostPathNodeID("h", "/"+hostile)},
		DetectedAt:  time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}}, map[string]string{
		model.InternetID: model.InternetLabel,
		node:             hostile,
	}
}

func hostileAlert() model.EnrichedAlert {
	return model.EnrichedAlert{
		RuleID:   "RT-001",
		Severity: model.SeverityHigh,
		Message:  hostile,
		Event: model.RuntimeEvent{
			Timestamp:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			PID:           42,
			Comm:          hostile,
			Filename:      "/tmp/" + hostile,
			ContainerID:   containerID,
			ContainerName: hostile,
		},
		BlastRadius: []string{"ROOT", hostile},
	}
}

func assertPrintable(t *testing.T, out string) {
	t.Helper()
	for i, r := range out {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			t.Fatalf("unprintable %U at byte %d of %q", r, i, out)
		}
	}
}

func TestTerminal(t *testing.T) {
	findings, labels := hostileFindings()
	var b bytes.Buffer
	term := &Terminal{W: &b, Labels: labels, Warnings: []string{hostile}}
	if err := term.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	assertPrintable(t, out)
	// Untrusted new lines must not start lines of their own.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "y<!channel>") {
			t.Errorf("a hostile value started a line: %q", line)
		}
	}
	for _, want := range []string{"1 finding (1 critical), scan INCOMPLETE", "warning: ", "TOXIC-002",
		"path: Internet -> x?[2J"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	b.Reset()
	if err := term.SendAlert(context.Background(), hostileAlert()); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, b.String())
	if n := strings.Count(b.String(), "\n"); n != 3 {
		t.Errorf("alert took %d lines:\n%s", n, b.String())
	}
}

func TestTerminalNeverCallsAnIncompleteScanClean(t *testing.T) {
	for _, complete := range []bool{true, false} {
		var b bytes.Buffer
		if err := (&Terminal{W: &b, Complete: complete}).SendFindings(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(b.String(), "Nothing found."); got != complete {
			t.Errorf("complete=%v:\n%s", complete, b.String())
		}
	}
}

func TestSummaryOrdersBySeverity(t *testing.T) {
	f := func(s string) model.Finding { return model.Finding{Severity: s} }
	got := summary([]model.Finding{f("LOW"), f("HIGH"), f("CRITICAL"), f("HIGH")})
	if want := "4 findings (1 critical, 2 high, 1 low)"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := (&JSON{W: &b}).SendFindings(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_version": 1`, `"complete": false`, `"warnings": []`, `"findings": []`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, b.String())
		}
	}

	findings, _ := hostileFindings()
	b.Reset()
	if err := (&JSON{W: &b, Warnings: []string{hostile}, Complete: true}).SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, b.String())
	var doc findingsDocument
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	// Escaped, not altered.
	if !doc.Complete || doc.Findings[0].Description != hostile || doc.Warnings[0] != hostile {
		t.Errorf("values changed: %+v", doc)
	}

	b.Reset()
	if err := (&JSON{W: &b}).SendAlert(context.Background(), hostileAlert()); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, b.String())
	if strings.Count(b.String(), "\n") != 1 {
		t.Errorf("an alert is not one line: %q", b.String())
	}
}

func TestEncodeEscapesBeyondTheBasicPlane(t *testing.T) {
	in := "a\U000e0041b" // an invisible tag character
	data, err := encode(in, false)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	if err := json.Unmarshal(data, &out); err != nil || out != in {
		t.Fatalf("round trip = %q, %v", out, err)
	}
	assertPrintable(t, string(data))
}

func TestSARIF(t *testing.T) {
	findings, labels := hostileFindings()
	second := findings[0]
	second.ID = "TOXIC-002:other"
	findings = append(findings, second)

	var b bytes.Buffer
	s := &SARIF{W: &b, Labels: labels, Warnings: []string{hostile}, Version: "v0.1.0"}
	if err := s.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, b.String())
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	// Viewers show the decoded strings, so those must be clean too.
	var decoded any
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			assertPrintable(t, v)
			if strings.Contains(v, "\n") {
				t.Errorf("new line in %q", v)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(decoded)
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Tool.Driver.Rules) != 1 || len(run.Results) != 2 {
		t.Fatalf("version %s, %d rules, %d results", log.Version, len(run.Tool.Driver.Rules), len(run.Results))
	}
	if run.Invocations[0].ExecutionSuccessful {
		t.Error("an incomplete scan is reported as successful")
	}
	if len(run.Invocations[0].Notifications) != 1 {
		t.Error("the warning is missing")
	}
	r := run.Results[0]
	loc := r.Locations[0]
	uri := loc.PhysicalLocation.ArtifactLocation.URI
	rest, ok := strings.CutPrefix(uri, "containers/")
	if !ok || strings.ContainsAny(rest, "/ <>[]\\") {
		t.Errorf("uri = %q", uri)
	}
	if loc.PhysicalLocation.Region.StartLine != 1 || loc.LogicalLocations[0].Name == "" {
		t.Errorf("location = %+v", loc)
	}
	if strings.Contains(r.Message.Text, "[click](") {
		t.Errorf("a link survived: %q", r.Message.Text)
	}
	if r.Level != "error" || r.PartialFingerprints["primaryLocationLineHash"] == "" {
		t.Errorf("result = %+v", r)
	}

	if err := s.SendAlert(context.Background(), hostileAlert()); err == nil {
		t.Error("SARIF accepted an alert")
	}
}

func TestSARIFWithNothingHasEmptyLists(t *testing.T) {
	var b bytes.Buffer
	if err := (&SARIF{W: &b, Complete: true}).SendFindings(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"results": []`, `"rules": []`, `"executionSuccessful": true`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, b.String())
		}
	}
}

func TestSARIFContainerName(t *testing.T) {
	node := model.ContainerNodeID(containerID)
	tests := []struct {
		name   string
		labels map[string]string
		f      model.Finding
		want   string
	}{
		{"label", map[string]string{node: "web"}, model.Finding{Path: []string{node}}, "web"},
		{"no label", nil, model.Finding{Path: []string{node}}, "0123456789ab"},
		{"no path", nil, model.Finding{ID: "TOXIC-001:abc"}, "abc"},
		{"nothing", nil, model.Finding{}, "unknown"},
	}
	for _, tt := range tests {
		if got := (&SARIF{Labels: tt.labels}).container(tt.f); got != tt.want {
			t.Errorf("%s: container = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestAlertWithoutBlastRadiusSaysNone(t *testing.T) {
	var out strings.Builder
	alert := model.EnrichedAlert{RuleID: "RT-001", BlastRadius: []string{}}
	if err := (&Terminal{W: &out}).SendAlert(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "blast radius: none\n") {
		t.Errorf("%q", out.String())
	}
}

func TestAConnectionIsNotAFile(t *testing.T) {
	for address, want := range map[string]string{
		"192.0.2.7":              "address: 192.0.2.7:4444",
		"2001:db8::1":            "address: [2001:db8::1]:4444",
		"\x1b[2J\u202e192.0.2.7": "192.0.2.7:4444",
	} {
		a := hostileAlert()
		a.Event.Kind, a.Event.Address, a.Event.Port = model.EventConnect, address, 4444
		var b bytes.Buffer
		if err := (&Terminal{W: &b}).SendAlert(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		w, bodies := receiver(t, nil)
		w.kind = kindSlack
		if err := w.SendAlert(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		for _, out := range []string{b.String(), chatText(t, bodies()[0], "text")} {
			assertPrintable(t, out)
			if !strings.Contains(out, want) || strings.Contains(out, "file: ") {
				t.Errorf("want %q in:\n%s", want, out)
			}
		}
	}
}
