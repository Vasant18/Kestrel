package gcp_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/gcp"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

const paths = `
path_rules:
  - id: T-PUBLIC
    severity: CRITICAL
    title: public bucket
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES], node: [BUCKET], where: [{property: public, is: true}]}
    fix: x
  - id: T-EXPOSED
    severity: CRITICAL
    title: exposed machine can read sensitive data
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES, ROUTES_TO], node: [MACHINE, LOAD_BALANCER], hops: 2}
      - {edge: [RUNS_AS], node: [IDENTITY]}
      - {edge: [CAN_READ], node: [BUCKET], where: [{property: public, is: false}]}
      - {edge: [HOLDS_DATA], node: [DATA_CLASS]}
    fix: x
`

// fixtureScan scans the fixture project with samples of the objects.
func fixtureScanWith(t *testing.T) (*model.Scan, *gcp.Fake) {
	t.Helper()
	fake := gcp.NewFake(t)
	o := fake.Options(t)
	o.SampleData = true
	collector, err := gcp.New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := collector.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return scan, fake
}

func fixtureScan(t *testing.T) *model.Scan {
	scan, _ := fixtureScanWith(t)
	return scan
}

// The two facts of the fixture, from the answers of the services to a finding.
func TestExposedInstanceReadsAPrivateBucket(t *testing.T) {
	scan, fake := fixtureScanWith(t)
	// The metadata service of the fixture gives no token, so gcloud is asked.
	unknown := slices.DeleteFunc(fake.Unknown(), func(r string) bool { return strings.Contains(r, "metadata.google.internal") })
	if len(unknown) > 0 {
		t.Errorf("requests with no documented answer: %q", unknown)
	}
	if !scan.Complete {
		t.Errorf("warnings: %q", scan.Warnings)
	}
	for _, n := range scan.Nodes {
		if err := model.CheckProperties(n.Properties); err != nil {
			t.Errorf("%s: %v", n.ID, err)
		}
	}
	for _, e := range scan.Edges {
		if err := model.CheckProperties(e.Properties); err != nil {
			t.Errorf("%s -> %s: %v", e.From, e.To, err)
		}
	}
	// No value of a variable or of metadata is kept, nor anything of a sample.
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"not-a-real-", "IOSFODNN7" + "EXAMPLE\n", "not-a-key", "test-access-token"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the scan holds %q", secret)
		}
	}

	set, err := rules.Parse([]byte(paths))
	if err != nil {
		t.Fatal(err)
	}
	_, evaluation := graph.Judge([]model.Scan{*scan}, set, time.Now())
	found := map[string][]string{}
	for _, f := range evaluation.Findings {
		if f.Conditional {
			t.Errorf("%s is conditional", f.RuleID)
		}
		found[f.RuleID] = append(found[f.RuleID], strings.Join(f.Path, " > "))
	}
	public := "bucket:gcp://storage.googleapis.com/projects/_/buckets/demo-public-site"
	if got := found["T-PUBLIC"]; len(got) != 1 || got[0] != "internet > "+public {
		t.Errorf("public bucket: %q", got)
	}
	private := "bucket:gcp://storage.googleapis.com/projects/_/buckets/demo-private-data"
	want := []string{
		"machine:gcp://compute.googleapis.com/projects/demo-project/zones/us-central1-a/instances/web-1",
		"identity:gcp://iam.googleapis.com/projects/-/serviceAccounts/web@demo-project.iam.gserviceaccount.com",
		private, "data:private-key",
	}
	if got := found["T-EXPOSED"]; len(got) != 1 || got[0] != "internet > "+strings.Join(want, " > ") {
		t.Errorf("exposed machine: %q", got)
	}
	// The load balancer leads to the same machine.
	balancer := "load_balancer:gcp://compute.googleapis.com/projects/demo-project/global/forwardingRules/web-https"
	if !slices.ContainsFunc(scan.Edges, func(e model.Edge) bool {
		return e.From == balancer && e.Type == model.EdgeRoutesTo && e.To == want[0]
	}) {
		t.Error("the load balancer does not route to the instance")
	}
}
