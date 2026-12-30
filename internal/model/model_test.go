package model

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestCheckProperties(t *testing.T) {
	good := map[string]any{
		PropPublic: true, PropEngine: "x", PropBackupDays: 7, PropMinTLS: 1.2,
		PropTags: []string{"a=b"}, PropOpenPorts: []any{"all"}, PropCreatedAt: "2026-01-01T00:00:00Z",
	}
	if err := CheckProperties(good); err != nil {
		t.Error(err)
	}
	for name, v := range map[string]any{
		"nope": true, PropPublic: "true", PropEngine: 1, PropBackupDays: "7", PropMinTLS: math.NaN(),
		PropTags: []any{"a", 1}, PropCreatedAt: "yesterday", PropOpenPorts: "all", PropEncrypted: nil,
	} {
		if CheckProperties(map[string]any{name: v}) == nil {
			t.Errorf("%s = %v was accepted", name, v)
		}
	}
}

func TestAPropertyHasOneKind(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a second kind for one name was accepted")
		}
	}()
	register(map[string]Kind{PropPublic: KindString})
}

func TestBuilder(t *testing.T) {
	b := NewBuilder()
	b.Add(Node{ID: "bucket:aws:a", Type: NodeBucket, Label: "a", Properties: map[string]any{PropAccount: "1"}})
	if !b.Set("bucket:aws:a", PropPublic, true) || b.Set("bucket:aws:b", PropPublic, true) {
		t.Error("Set reports whether the node is there")
	}
	b.Link("internet", EdgeExposes, "bucket:aws:a", nil)
	s := b.Scan(Source{Kind: SourceAWS, ID: "1"}, time.Unix(0, 0), nil)
	if len(s.Nodes) != 1 || len(s.Edges) != 1 || !Bool(s.Nodes[0].Properties, PropPublic) || !s.Complete {
		t.Errorf("scan = %+v", s)
	}
	if b.Scan(Source{Kind: SourceAWS, ID: "1"}, time.Unix(0, 0), []string{"x was denied"}).Complete {
		t.Error("a scan with a warning is not complete")
	}
}

func TestASourceOwnsItsOwnNodes(t *testing.T) {
	aws := Source{Kind: SourceAWS, ID: "1"}
	for id, want := range map[string]bool{
		ResourceID(NodeBucket, SourceAWS, "arn:aws:s3:::a"): true,
		ResourceID(NodeBucket, SourceGCP, "a"):              false,
		InternetID:                                          true,
		CVENodeID("CVE-2026-1"):                             true,
		DataClassNodeID("email"):                            true,
	} {
		if got := aws.Owns(id); got != want {
			t.Errorf("aws owns %s = %v", id, got)
		}
	}
}

func TestSourceKeys(t *testing.T) {
	s := Source{Kind: SourceAWS, ID: "123456789012"}
	if got, ok := ParseSourceKey(s.Key()); !ok || got.Kind != s.Kind || got.ID != s.ID {
		t.Errorf("%q gave %+v, %v", s.Key(), got, ok)
	}
	for _, key := range []string{"", "aws", "mars:1", "aws:"} {
		if _, ok := ParseSourceKey(key); ok {
			t.Errorf("%q was accepted", key)
		}
	}
}

func TestCleanRepository(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Acme/App.git":        "github.com/acme/app",
		"git@github.com:acme/app.git":            "github.com/acme/app",
		"https://user:pw@github.com/acme/app":    "github.com/acme/app",
		"ssh://git@gitlab.example/acme/team/app": "gitlab.example/acme/team/app",
		"not a repository":                       "",
	} {
		if got := CleanRepository(in); !strings.EqualFold(got, want) || strings.Contains(got, "pw") {
			t.Errorf("CleanRepository(%q) = %q, want %q", in, got, want)
		}
	}
}
