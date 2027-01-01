package graph

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const toData = `path_rules:
  - id: DATA
    severity: CRITICAL
    title: reachable machine leads to data
    why: Take the role away.
    path:
      - {node: [INTERNET]}
      - {edge: [EXPOSES], node: [MACHINE], where: [{property: running, is: true}]}
      - {has: {edge: HAS_CVE, where: [{property: severity, at_least: HIGH}]}}
      - {edge: [RUNS_AS, CAN_ASSUME], node: [IDENTITY], hops: 3}
      - {edge: [CAN_READ], node: [BUCKET]}
`

// estate is a machine on the internet whose role reads a bucket.
type estate struct {
	*cloud
	net, vm, role, bucket string
}

func newEstate(vm props) *estate {
	e := &estate{cloud: newCloud(model.SourceAWS, "1")}
	e.net = e.internet()
	e.vm = e.node(model.NodeMachine, "web", vm)
	e.role = e.node(model.NodeIdentity, "app", nil)
	e.bucket = e.node(model.NodeBucket, "invoices", props{model.PropAccount: "1"})
	cve := e.shared(model.NodeCVE, model.CVENodeID("CVE-2026-1"), "CVE-2026-1", props{model.PropSeverity: "CRITICAL"})
	e.b.Link(e.net, model.EdgeExposes, e.vm, props{model.PropScope: model.ScopeInternet})
	if vm[model.PropCVEScan] == model.CVEScanOK {
		e.b.Link(e.vm, model.EdgeHasCVE, cve, props{model.PropSeverity: "CRITICAL", model.PropPackage: "openssl"})
	}
	e.b.Link(e.vm, model.EdgeRunsAs, e.role, nil)
	return e
}

func scanned() props { return props{model.PropRunning: true, model.PropCVEScan: model.CVEScanOK} }

func judge(t *testing.T, text string, scans ...model.Scan) *Evaluation {
	t.Helper()
	_, e := Judge(scans, ruleSet(t, text), at)
	return e
}

func TestAPathToData(t *testing.T) {
	x := newEstate(scanned())
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	e := judge(t, toData, x.scan())
	if len(e.Findings) != 1 || !e.Complete {
		t.Fatalf("findings %d, warnings %v", len(e.Findings), e.Warnings)
	}
	f := e.Findings[0]
	if want := []string{x.net, x.vm, x.role, x.bucket}; !slices.Equal(f.Path, want) {
		t.Errorf("path = %v", f.Path)
	}
	if f.Resource != x.vm || f.Source != "aws:1" || f.Category != "attack-path" || f.Conditional {
		t.Errorf("finding = %+v", f)
	}
	if !slices.Contains(f.Evidence, model.CVENodeID("CVE-2026-1")) {
		t.Errorf("evidence = %v", f.Evidence)
	}
	for _, want := range []string{"web", "CVE-2026-1 (CRITICAL in openssl)", "invoices", "Take the role away."} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("%q is not in %q", want, f.Description)
		}
	}
	if len(e.Checks) != 1 || e.Checks[0].Failed != 1 {
		t.Errorf("checks = %+v", e.Checks)
	}
}

func TestNoPathNoFinding(t *testing.T) {
	x := newEstate(scanned())
	if e := judge(t, toData, x.scan()); len(e.Findings) != 0 || !e.Complete {
		t.Errorf("without the read right: %v, %v", e.Findings, e.Warnings)
	}
	stopped := scanned()
	stopped[model.PropRunning] = false
	x = newEstate(stopped)
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	if e := judge(t, toData, x.scan()); len(e.Findings) != 0 || !e.Complete {
		t.Errorf("a stopped machine: %v, %v", e.Findings, e.Warnings)
	}
}

func TestWhatIsNotKnownIsSaid(t *testing.T) {
	for name, tt := range map[string]struct {
		vm   props
		want string
	}{
		"not scanned":     {props{model.PropRunning: true}, "vulnerabilities"},
		"scan failed":     {props{model.PropRunning: true, model.PropCVEScan: model.CVEScanFailed}, "vulnerabilities"},
		"state not known": {props{model.PropCVEScan: model.CVEScanOK}, "running"},
	} {
		x := newEstate(tt.vm)
		x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
		e := judge(t, toData, x.scan())
		if len(e.Findings) != 0 || e.Complete || !strings.Contains(strings.Join(e.Warnings, "\n"), tt.want) {
			t.Errorf("%s: findings %d, complete %v, warnings %q", name, len(e.Findings), e.Complete, e.Warnings)
		}
		if len(e.Checks) != 1 || e.Checks[0].Unknown != 1 {
			t.Errorf("%s: checks %+v", name, e.Checks)
		}
	}
}

func TestAFoundVulnerabilityCountsWhateverTheScanDid(t *testing.T) {
	x := newEstate(props{model.PropRunning: true, model.PropCVEScan: model.CVEScanFailed})
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	x.b.Link(x.vm, model.EdgeHasCVE, model.CVENodeID("CVE-2026-1"), props{model.PropSeverity: "CRITICAL"})
	if e := judge(t, toData, x.scan()); len(e.Findings) != 1 {
		t.Errorf("findings %d, warnings %q", len(e.Findings), e.Warnings)
	}
}

func TestAPolicyConditionIsSaid(t *testing.T) {
	x := newEstate(scanned())
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, props{model.PropConditional: true, model.PropCondition: "aws:SourceIp"})
	e := judge(t, toData, x.scan())
	if len(e.Findings) != 1 || !e.Findings[0].Conditional || !strings.Contains(e.Findings[0].Description, "condition in a policy") {
		t.Fatalf("findings = %+v", e.Findings)
	}
	// A second way without a condition settles it.
	other := x.node(model.NodeIdentity, "other", nil)
	x.b.Link(x.role, model.EdgeCanAssume, other, nil)
	x.b.Link(other, model.EdgeCanRead, x.bucket, nil)
	e = judge(t, toData, x.scan())
	if len(e.Findings) != 1 || e.Findings[0].Conditional || !slices.Contains(e.Findings[0].Path, other) {
		t.Errorf("findings = %+v", e.Findings)
	}
}

func TestHopsAreALimit(t *testing.T) {
	for hops, want := range map[int]int{1: 1, 2: 1, 3: 0} { // the machine to its role is the first of three
		x := newEstate(scanned())
		last := x.role
		for i := range hops {
			next := x.node(model.NodeIdentity, fmt.Sprintf("r%d", i), nil)
			x.b.Link(last, model.EdgeCanAssume, next, nil)
			x.b.Link(next, model.EdgeCanAssume, last, nil) // a loop does not hold the search
			last = next
		}
		x.b.Link(last, model.EdgeCanRead, x.bucket, nil)
		if e := judge(t, toData, x.scan()); len(e.Findings) != want {
			t.Errorf("%d roles in a row: %d findings, want %d", hops, len(e.Findings), want)
		}
	}
}

func TestARightOverAWholeAccount(t *testing.T) {
	x := newEstate(scanned())
	x.node(model.NodeBucket, "payroll", props{model.PropAccount: "1"})
	x.node(model.NodeBucket, "elsewhere", props{model.PropAccount: "2"})
	account := x.node(model.NodeAccount, "1", props{model.PropAccount: "1"})
	x.b.Link(x.role, model.EdgeCanRead, account, props{model.PropAllOf: string(model.NodeBucket)})
	e := judge(t, toData, x.scan())
	if len(e.Findings) != 1 {
		t.Fatalf("findings = %+v", e.Findings)
	}
	f := e.Findings[0]
	if slices.Contains(f.Path, account) || !strings.Contains(f.Description, "2 buckets") || strings.Contains(f.Description, "elsewhere") {
		t.Errorf("path %v, %q", f.Path, f.Description)
	}
}

func TestOneFindingForEachMachine(t *testing.T) {
	x := newEstate(scanned())
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	second := x.node(model.NodeMachine, "web-2", scanned())
	x.b.Link(x.net, model.EdgeExposes, second, props{model.PropScope: model.ScopeInternet})
	x.b.Link(second, model.EdgeHasCVE, model.CVENodeID("CVE-2026-1"), props{model.PropSeverity: "CRITICAL"})
	x.b.Link(second, model.EdgeRunsAs, x.role, nil)
	e := judge(t, toData, x.scan())
	if len(e.Findings) != 2 || e.Findings[0].ID == e.Findings[1].ID {
		t.Fatalf("findings = %+v", e.Findings)
	}
	// The one edge both need is the first thing to fix.
	if len(e.Cuts) == 0 || e.Cuts[0].From != x.role || e.Cuts[0].To != x.bucket || len(e.Cuts[0].Findings) != 2 {
		t.Errorf("cuts = %+v", e.Cuts)
	}
}

func TestACutThatHelpsNothingIsNotGiven(t *testing.T) {
	x := newEstate(scanned())
	x.b.Link(x.role, model.EdgeCanRead, x.bucket, nil)
	other := x.node(model.NodeBucket, "payroll", nil)
	x.b.Link(x.role, model.EdgeCanRead, other, nil)
	for _, c := range judge(t, toData, x.scan()).Cuts {
		if c.To == x.bucket || c.To == other {
			t.Errorf("removing %s -> %s leaves the other bucket", c.FromLabel, c.ToLabel)
		}
	}
}

func TestExposureNobodyChecked(t *testing.T) {
	x := newCloud(model.SourceDocker, "h")
	net, c := x.internet(), x.node(model.NodeContainer, "web", nil)
	x.b.Link(net, model.EdgeExposes, c, props{model.PropScope: model.ScopeNetwork})
	bucket := x.node(model.NodeBucket, "b", nil)
	x.b.Link(c, model.EdgeCanRead, bucket, nil)
	e := judge(t, `path_rules:
  - {id: P, severity: HIGH, title: t, path: [{node: [INTERNET]}, {edge: [EXPOSES], node: [CONTAINER]}, {edge: [CAN_READ], node: [BUCKET]}]}
`, x.scan())
	if len(e.Findings) != 1 || !strings.Contains(e.Findings[0].Description, "unless something in front of it blocks that") {
		t.Errorf("findings = %+v", e.Findings)
	}
}

const storage = `posture_rules:
  - id: BUCKET-LOG
    severity: MEDIUM
    category: logging
    title: Bucket without access log
    resource: BUCKET
    provider: aws
    applies: [{property: status, not: deleting}]
    where: [{property: logging, is: false}]
    fix: Turn it on.
    controls: {cis-aws-5.0.0: ["2.1"]}
`

func TestPosture(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	bad := a.node(model.NodeBucket, "bad", props{model.PropStatus: "active", model.PropLogging: false})
	a.node(model.NodeBucket, "good", props{model.PropStatus: "active", model.PropLogging: true})
	a.node(model.NodeBucket, "going", props{model.PropStatus: "deleting", model.PropLogging: false})
	a.node(model.NodeBucket, "denied", props{model.PropStatus: "active"})
	gcp := newCloud(model.SourceGCP, "p")
	gcp.node(model.NodeBucket, "g", props{model.PropStatus: "active", model.PropLogging: false})
	// A bucket that another source only names is not judged.
	gcp.shared(model.NodeBucket, model.ResourceID(model.NodeBucket, model.SourceAWS, "named"), "named", props{model.PropStatus: "active", model.PropLogging: false})

	e := judge(t, storage, a.scan(), gcp.scan())
	if len(e.Findings) != 1 || e.Findings[0].Resource != bad || e.Findings[0].Fix != "Turn it on." || e.Findings[0].Category != "logging" {
		t.Errorf("findings = %+v", e.Findings)
	}
	if want := (model.Check{RuleID: "BUCKET-LOG", Passed: 1, Failed: 1, Unknown: 1}); len(e.Checks) != 1 || e.Checks[0] != want {
		t.Errorf("checks = %+v, want %+v", e.Checks, want)
	}
	if e.Complete || len(e.Warnings) != 1 || !strings.Contains(e.Warnings[0], "BUCKET-LOG could not be judged for denied: logging is not known") {
		t.Errorf("complete %v, warnings %q", e.Complete, e.Warnings)
	}
}

func TestExceptionsAcceptAFinding(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	id := a.node(model.NodeBucket, "bad", props{model.PropStatus: "active", model.PropLogging: false})
	with := func(resource, until string) *Evaluation {
		return judge(t, storage+fmt.Sprintf("exceptions:\n  - {rule: BUCKET-LOG, resource: %q, reason: public files, until: %s}\n", resource, until), a.scan())
	}
	e := with(id, "2026-01-02")
	if len(e.Findings) != 1 || e.Findings[0].Accepted != "public files" || len(e.Open()) != 0 || e.Checks[0].Accepted != 1 || !e.Complete {
		t.Errorf("accepted: %+v, checks %+v, warnings %v", e.Findings, e.Checks, e.Warnings)
	}
	for name, e := range map[string]*Evaluation{"matches no finding": with("bucket:aws:x", "2027-01-01"), "ended on 2026-01-01": with(id, "2026-01-01")} {
		if len(e.Open()) != 1 || !e.Complete || !strings.Contains(strings.Join(e.Warnings, "\n"), name) {
			t.Errorf("%s: open %d, complete %v, warnings %q", name, len(e.Open()), e.Complete, e.Warnings)
		}
	}
}

func TestAnOldScanIsSaid(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	s := a.scan()
	s.TakenAt = at.Add(-9 * 24 * time.Hour)
	e := judge(t, storage, s)
	if !strings.Contains(strings.Join(e.Warnings, "\n"), "was last scanned 9 days ago") {
		t.Errorf("warnings = %q", e.Warnings)
	}
}

func TestAScanWithGapsIsNotComplete(t *testing.T) {
	a := newCloud(model.SourceAWS, "1")
	if e := judge(t, storage, a.scan("aws: s3:GetBucketLogging was denied")); e.Complete || len(e.Warnings) != 1 {
		t.Errorf("complete %v, warnings %q", e.Complete, e.Warnings)
	}
}

func TestTheAnswerDoesNotDependOnOrder(t *testing.T) {
	x := newEstate(scanned())
	for i := range 8 {
		b := x.node(model.NodeBucket, fmt.Sprintf("b%d", i), nil)
		x.b.Link(x.role, model.EdgeCanRead, b, nil)
	}
	s := x.scan()
	first := judge(t, toData, s)
	slices.Reverse(s.Nodes)
	slices.Reverse(s.Edges)
	second := judge(t, toData, s)
	if fmt.Sprint(first.Findings, first.Cuts, first.Warnings) != fmt.Sprint(second.Findings, second.Cuts, second.Warnings) {
		t.Errorf("order changes the answer:\n%+v\n%+v", first.Findings, second.Findings)
	}
}

func TestADenseGraphEnds(t *testing.T) {
	x := newEstate(scanned())
	var roles []string
	for i := range 300 {
		roles = append(roles, x.node(model.NodeIdentity, fmt.Sprintf("r%d", i), nil))
	}
	for _, from := range append(roles, x.role) {
		for _, to := range roles {
			x.b.Link(from, model.EdgeCanAssume, to, nil)
		}
	}
	x.b.Link(roles[299], model.EdgeCanRead, x.bucket, nil)
	start := time.Now()
	e := judge(t, toData, x.scan())
	if len(e.Findings) != 1 {
		t.Errorf("findings %d, warnings %v", len(e.Findings), e.Warnings)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}

// One identity may hold a right over all buckets and one over all databases. The
// two edges go to the same account and are not the same edge.
func TestRightsOverTwoTypesInOneAccount(t *testing.T) {
	x := newEstate(scanned())
	db := x.node(model.NodeDatabase, "orders", props{model.PropAccount: "1"})
	account := x.node(model.NodeAccount, "1", props{model.PropAccount: "1"})
	for _, typ := range []model.NodeType{model.NodeBucket, model.NodeDatabase} {
		x.b.Link(x.role, model.EdgeCanRead, account, props{model.PropAllOf: string(typ)})
	}
	for typ, want := range map[string]string{"BUCKET": x.bucket, "DATABASE": db} {
		e := judge(t, strings.Replace(toData, "node: [BUCKET]", "node: ["+typ+"]", 1), x.scan())
		if len(e.Findings) != 1 || !slices.Contains(e.Findings[0].Path, want) {
			t.Errorf("%s: findings = %+v", typ, e.Findings)
		}
	}
}

// The order of edges is the same on every run, so two edges are never equal.
func TestEdgesOfOneAccountHaveAnOrder(t *testing.T) {
	a := edgeKey{from: "x", to: "y", allOf: "BUCKET"}
	b := edgeKey{from: "x", to: "y", allOf: "DATABASE"}
	if compareKeys(a, b) >= 0 || compareKeys(b, a) <= 0 {
		t.Error("two edges that differ in all_of compare as equal")
	}
}

// The scan of a host and the scan of a cloud describe one machine. The rules for
// hosts judge it, and a machine no host scan read is left alone.
func TestHostRulesJudgeAMachineTheCloudAlsoSees(t *testing.T) {
	const text = `posture_rules:
  - {id: H, severity: HIGH, category: host, title: t, resource: MACHINE, provider: host, fix: f, where: [{property: logging, is: false}]}
`
	aws, host := newCloud(model.SourceAWS, "1"), newCloud(model.SourceHost, "h")
	vm := aws.node(model.NodeMachine, "i-1", props{model.PropInstanceID: "aws:i-1", model.PropProvider: "aws"})
	aws.node(model.NodeMachine, "i-2", props{model.PropInstanceID: "aws:i-2", model.PropProvider: "aws", model.PropLogging: false})
	host.node(model.NodeMachine, "h", props{model.PropInstanceID: "aws:i-1", model.PropProvider: "host", model.PropHostScanned: true, model.PropLogging: false})
	e := judge(t, text, aws.scan(), host.scan())
	if len(e.Findings) != 1 || e.Findings[0].Resource != vm || e.Checks[0].Unknown != 0 {
		t.Errorf("findings = %+v, checks = %+v", e.Findings, e.Checks)
	}
}

func TestNothingScannedIsNotClean(t *testing.T) {
	if e := judge(t, toData); e.Complete || len(e.Warnings) == 0 {
		t.Errorf("complete %v, warnings %q", e.Complete, e.Warnings)
	}
}
