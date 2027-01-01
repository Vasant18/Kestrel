package activity

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

var start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func yes() *bool { v := true; return &v }
func no() *bool  { v := false; return &v }

func builtin(t *testing.T) *rules.Set {
	t.Helper()
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// counting is a set with one rule that needs three failed calls in ten minutes.
func counting() *rules.Set {
	return &rules.Set{Activity: []rules.ActivityRule{{
		ID: "COUNT", Severity: "HIGH", Title: "many", Provider: "aws", Actions: []string{"*"},
		Where: []rules.ActivityCondition{{Field: "succeeded", Is: false}}, Count: 3, WithinMinutes: 10,
	}}}
}

// every is a set with one rule that alerts on each event of aws.
func every() *rules.Set {
	return &rules.Set{Activity: []rules.ActivityRule{{
		ID: "EVERY", Severity: "LOW", Title: "seen", Provider: "aws", Actions: []string{"*"},
	}}}
}

func failed(id string, minute int) model.ActivityEvent {
	return model.ActivityEvent{
		ID: id, Provider: "aws", Account: "111122223333", Action: "s3.amazonaws.com:GetObject",
		Actor: "alice", Time: start.Add(time.Duration(minute) * time.Minute), Succeeded: no(),
	}
}

func clock(at time.Time) func() time.Time { return func() time.Time { return at } }

func TestBuiltinRules(t *testing.T) {
	ok := model.ActivityEvent{Succeeded: yes()}
	bad := model.ActivityEvent{Succeeded: no()}
	tests := []struct {
		rule, provider, action string
		event                  model.ActivityEvent // what else the event says
	}{
		{"CLOUD-AWS-001", "aws", "cloudtrail.amazonaws.com:StopLogging", ok},
		{"CLOUD-AWS-002", "aws", "cloudtrail.amazonaws.com:UpdateTrail", ok},
		{"CLOUD-AWS-003", "aws", "ec2.amazonaws.com:DescribeInstances", model.ActivityEvent{Root: yes()}},
		{"CLOUD-AWS-004", "aws", "signin.amazonaws.com:ConsoleLogin", model.ActivityEvent{Succeeded: yes(), MFA: no()}},
		{"CLOUD-AWS-005", "aws", "signin.amazonaws.com:ConsoleLogin", bad},
		{"CLOUD-AWS-006", "aws", "s3.amazonaws.com:GetObject", bad},
		{"CLOUD-AWS-007", "aws", "iam.amazonaws.com:CreateAccessKey", ok},
		{"CLOUD-AWS-008", "aws", "iam.amazonaws.com:AttachRolePolicy", ok},
		{"CLOUD-AWS-009", "aws", "s3.amazonaws.com:DeleteBucketPublicAccessBlock", ok},
		{"CLOUD-AWS-010", "aws", "s3.amazonaws.com:PutBucketPolicy", ok},
		{"CLOUD-AWS-011", "aws", "ec2.amazonaws.com:AuthorizeSecurityGroupIngress", ok},
		{"CLOUD-AWS-012", "aws", "ec2.amazonaws.com:ModifySnapshotAttribute", ok},
		{"CLOUD-AWS-013", "aws", "guardduty.amazonaws.com:DeleteDetector", ok},
		{"CLOUD-AWS-014", "aws", "kms.amazonaws.com:ScheduleKeyDeletion", ok},
		{"CLOUD-AWS-015", "aws", "iam.amazonaws.com:CreateLoginProfile", ok},
		{"CLOUD-AWS-016", "aws", "iam.amazonaws.com:DeactivateMFADevice", ok},
		{"CLOUD-AWS-017", "aws", "s3.amazonaws.com:PutBucketPublicAccessBlock", ok},
		{"CLOUD-AWS-018", "aws", "guardduty.amazonaws.com:UpdateDetector", ok},
		{"CLOUD-AWS-019", "aws", "lambda.amazonaws.com:AddPermission20150331v2", ok},
		{"CLOUD-AWS-020", "aws", "ec2.amazonaws.com:DeleteFlowLogs", ok},
		{"CLOUD-AWS-021", "aws", "iam.amazonaws.com:CreateSAMLProvider", ok},
		{"CLOUD-AWS-022", "aws", "ec2.amazonaws.com:CreateNetworkAclEntry", ok},
		{"CLOUD-AWS-023", "aws", "s3.amazonaws.com:PutBucketReplication", ok},
		{"CLOUD-GCP-001", "gcp", "logging.googleapis.com:google.logging.v2.ConfigServiceV2.DeleteSink", ok},
		{"CLOUD-GCP-002", "gcp", "logging.googleapis.com:google.logging.v2.ConfigServiceV2.UpdateSink", ok},
		{"CLOUD-GCP-003", "gcp", "iam.googleapis.com:google.iam.admin.v1.CreateServiceAccountKey", ok},
		{"CLOUD-GCP-004", "gcp", "cloudresourcemanager.googleapis.com:SetIamPolicy", ok},
		{"CLOUD-GCP-005", "gcp", "iam.googleapis.com:google.iam.admin.v1.SetIAMPolicy", ok},
		{"CLOUD-GCP-006", "gcp", "compute.googleapis.com:v1.compute.firewalls.insert", ok},
		{"CLOUD-GCP-007", "gcp", "storage.googleapis.com:storage.setIamPermissions", ok},
		{"CLOUD-GCP-008", "gcp", "compute.googleapis.com:v1.compute.snapshots.setIamPolicy", ok},
		{"CLOUD-GCP-009", "gcp", "cloudkms.googleapis.com:DestroyCryptoKeyVersion", ok},
		{"CLOUD-GCP-010", "gcp", "storage.googleapis.com:storage.objects.get", bad},
		{"CLOUD-GCP-011", "gcp", "cloudkms.googleapis.com:UpdateCryptoKeyVersion", ok},
		{"CLOUD-GCP-012", "gcp", "iam.googleapis.com:google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider", ok},
		{"CLOUD-GCP-013", "gcp", "run.googleapis.com:google.cloud.run.v2.Services.SetIamPolicy", ok},
		{"CLOUD-GCP-014", "gcp", "serviceusage.googleapis.com:google.api.serviceusage.v1.ServiceUsage.DisableService", ok},
		{"CLOUD-AZ-001", "azure", "microsoft.insights:diagnosticsettings/delete", ok},
		{"CLOUD-AZ-002", "azure", "microsoft.authorization:roleassignments/write", ok},
		{"CLOUD-AZ-003", "azure", "microsoft.network:networksecuritygroups/securityrules/write", ok},
		{"CLOUD-AZ-004", "azure", "microsoft.compute:disks/begingetaccess/action", ok},
		{"CLOUD-AZ-005", "azure", "microsoft.storage:storageaccounts/listkeys/action", ok},
		{"CLOUD-AZ-006", "azure", "microsoft.security:pricings/write", ok},
		{"CLOUD-AZ-007", "azure", "microsoft.keyvault:vaults/delete", ok},
		{"CLOUD-AZ-008", "azure", "microsoft.managedidentity:userassignedidentities/federatedidentitycredentials/write", ok},
		{"CLOUD-AZ-009", "azure", "microsoft.storage:storageaccounts/read", bad},
		{"CLOUD-AZ-010", "azure", "microsoft.insights:diagnosticsettings/write", ok},
		{"CLOUD-AZ-011", "azure", "microsoft.keyvault:vaults/accesspolicies/write", ok},
		{"CLOUD-AZ-012", "azure", "microsoft.storage:storageaccounts/write", ok},
		{"CLOUD-K8S-001", "kubernetes", "kubernetes:list secrets", model.ActivityEvent{Succeeded: yes(), Anonymous: yes()}},
		{"CLOUD-K8S-002", "kubernetes", "kubernetes:create pods/exec", ok},
		{"CLOUD-K8S-003", "kubernetes", "kubernetes:create pods/portforward", ok},
		{"CLOUD-K8S-004", "kubernetes", "kubernetes:list secrets", ok},
		{"CLOUD-K8S-005", "kubernetes", "kubernetes:create clusterrolebindings", ok},
		{"CLOUD-K8S-006", "kubernetes", "kubernetes:patch pods/ephemeralcontainers", ok},
		{"CLOUD-K8S-007", "kubernetes", "kubernetes:delete validatingwebhookconfigurations", ok},
		{"CLOUD-K8S-008", "kubernetes", "kubernetes:get configmaps", bad},
		{"CLOUD-K8S-009", "kubernetes", "kubernetes:create rolebindings", ok},
		{"CLOUD-K8S-010", "kubernetes", "kubernetes:create nodes/proxy", ok},
		{"CLOUD-K8S-011", "kubernetes", "kubernetes:update certificatesigningrequests/approval", ok},
	}
	set := builtin(t)
	for _, r := range set.Activity {
		if !slices.ContainsFunc(tests, func(tt struct {
			rule, provider, action string
			event                  model.ActivityEvent
		}) bool {
			return tt.rule == r.ID
		}) {
			t.Errorf("%s has no case", r.ID)
		}
	}
	for _, tt := range tests {
		i := slices.IndexFunc(set.Activity, func(r rules.ActivityRule) bool { return r.ID == tt.rule })
		if i < 0 {
			t.Errorf("there is no rule %s", tt.rule)
			continue
		}
		rule := set.Activity[i]
		fired := func(change func(*model.ActivityEvent)) int {
			e := newEngine(&rules.Set{Activity: []rules.ActivityRule{rule}}, "", clock(start))
			n := 0
			for k := range max(rule.Count, 1) {
				ev := tt.event
				ev.ID, ev.Provider, ev.Action, ev.Actor = strconv.Itoa(k), tt.provider, tt.action, "someone"
				ev.Time = start.Add(time.Duration(k) * time.Second)
				change(&ev)
				n += len(e.handle(ev))
			}
			return n
		}
		if n := fired(func(*model.ActivityEvent) {}); n != 1 {
			t.Errorf("%s: %d alerts for %s", tt.rule, n, tt.action)
		}
		if n := fired(func(ev *model.ActivityEvent) { ev.Provider = "docker" }); n != 0 {
			t.Errorf("%s: fired for another provider", tt.rule)
		}
		// What the log did not say matches nothing.
		if len(rule.Where) > 0 {
			if n := fired(func(ev *model.ActivityEvent) { ev.Succeeded, ev.MFA, ev.Root, ev.Anonymous = nil, nil, nil, nil }); n != 0 {
				t.Errorf("%s: fired although the log says nothing about it", tt.rule)
			}
			if n := fired(func(ev *model.ActivityEvent) {
				for _, f := range []*(*bool){&ev.Succeeded, &ev.MFA, &ev.Root, &ev.Anonymous} {
					if *f != nil {
						v := !**f
						*f = &v
					}
				}
			}); n != 0 {
				t.Errorf("%s: fired for the opposite", tt.rule)
			}
		}
		if !slices.Equal(rule.Actions, []string{"*"}) && !slices.Equal(rule.Actions, []string{"kubernetes:*"}) {
			if n := fired(func(ev *model.ActivityEvent) { ev.Action = "example:DescribeNothing" }); n != 0 {
				t.Errorf("%s: fired for another action", tt.rule)
			}
		}
	}
}

func TestHealthChecksAreNotAnonymousAccess(t *testing.T) {
	e := newEngine(builtin(t), "", clock(start))
	for i, action := range []string{"kubernetes:get /healthz", "kubernetes:get /version", "kubernetes:get "} {
		ev := model.ActivityEvent{ID: strconv.Itoa(i), Provider: "kubernetes", Action: action, Anonymous: yes(), Succeeded: yes(), Time: start}
		if got := e.handle(ev); len(got) != 0 {
			t.Errorf("%q: %v", action, got[0].RuleID)
		}
	}
}

func TestCount(t *testing.T) {
	tests := []struct {
		name    string
		minutes []int // of failed calls by one actor, in the order they arrive
		alerts  int
	}{
		{"not enough", []int{0, 1}, 0},
		{"enough", []int{0, 1, 2}, 1},
		{"at the edge of the window", []int{0, 5, 10}, 1},
		{"spread too far", []int{0, 6, 11}, 0},
		{"a later window", []int{0, 20, 21, 22}, 1},
		{"late arrivals", []int{9, 0, 5}, 1},
		{"a late one fills a gap", []int{0, 20, 24, 22}, 1},
		{"quiet after an alert", []int{0, 1, 2, 3, 4, 5, 6}, 1},
		{"again after the quiet time", []int{0, 1, 2, 13, 14, 15}, 2},
		{"a late one of the same burst", []int{1, 2, 3, 0, 0, 0}, 1},
	}
	for _, tt := range tests {
		e := newEngine(counting(), "", clock(start.Add(time.Hour)))
		n := 0
		for i, minute := range tt.minutes {
			n += len(e.handle(failed(fmt.Sprint("e", i), minute)))
		}
		if n != tt.alerts {
			t.Errorf("%s: %d alerts, want %d", tt.name, n, tt.alerts)
		}
	}
}

func TestCountIsPerActorAndSkipsDuplicates(t *testing.T) {
	e := newEngine(counting(), "", clock(start))
	for i := range 10 {
		if got := e.handle(failed("same", 0)); len(got) != 0 {
			t.Fatalf("one event counted %d times raised an alert", i+1)
		}
	}
	if e.stats.Duplicates != 9 {
		t.Errorf("duplicates = %d", e.stats.Duplicates)
	}
	for i, actor := range []string{"a", "b", "c", "d"} {
		ev := failed(fmt.Sprint("x", i), i)
		ev.Actor = actor
		if got := e.handle(ev); len(got) != 0 {
			t.Fatal("calls of different actors were added up")
		}
	}
	for i, account := range []string{"1", "2", "3"} {
		ev := failed(fmt.Sprint("z", i), i)
		ev.Actor, ev.Account = "same", account
		if got := e.handle(ev); len(got) != 0 {
			t.Fatal("calls in different accounts were added up")
		}
	}
	// Without a name, the source address tells callers apart.
	n := 0
	for i, address := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.3", "192.0.2.1"} {
		ev := failed(fmt.Sprint("y", i), i)
		ev.Actor, ev.SourceAddress = "", address
		n += len(e.handle(ev))
	}
	if n != 1 {
		t.Errorf("by address: %d alerts", n)
	}
}

func TestEventsWithoutAnID(t *testing.T) {
	e := newEngine(every(), "", clock(start))
	a := failed("", 0)
	b := a
	b.Target = "other"
	if len(e.handle(a)) != 1 || len(e.handle(a)) != 0 || len(e.handle(b)) != 1 {
		t.Error("events without an id are not told apart by what they say")
	}
	// The same id in another account is another event.
	c, d := failed("1", 0), failed("1", 0)
	d.Account = "444455556666"
	if len(e.handle(c)) != 1 || len(e.handle(d)) != 1 {
		t.Error("two accounts share an id")
	}
}

func TestRateLimit(t *testing.T) {
	now := start
	e := newEngine(every(), "", func() time.Time { return now })
	n := 0
	send := func(from, to int, actor string) {
		for i := from; i < to; i++ {
			ev := failed(fmt.Sprint(actor, i), 0)
			ev.Actor = actor
			n += len(e.handle(ev))
		}
	}
	send(0, 30, "alice")
	if n != maxPerWindow || e.stats.Limited != 10 {
		t.Errorf("%d alerts, %d limited", n, e.stats.Limited)
	}
	send(0, 5, "bob")
	if n != maxPerWindow+5 {
		t.Errorf("another actor was limited too: %d", n)
	}
	now = now.Add(rateWindow)
	send(30, 33, "alice")
	if n != maxPerWindow+8 {
		t.Errorf("after a minute: %d", n)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	e := newEngine(counting(), "", clock(start))
	for i := range maxSeen + maxActors {
		ev := failed(strconv.Itoa(i), 0)
		ev.Actor = strconv.Itoa(i)
		e.handle(ev)
	}
	if len(e.memory.Seen) > maxSeen || len(e.memory.Counting) > maxActors {
		t.Errorf("seen %d, counting %d", len(e.memory.Seen), len(e.memory.Counting))
	}
	// One actor who never reaches the count does not grow either.
	m := newMemory()
	for i := range 10_000 {
		m.count("k", start.Add(time.Duration(i)*time.Hour), 3, time.Minute)
		m.count("same", start, maxCount, time.Second)
	}
	// Calls too far apart to add up, but all recent enough for a late one.
	for i := range 14 {
		m.count("steady", start.Add(time.Duration(2*i)*time.Minute), 3, time.Minute)
	}
	if len(m.Counting["k"]) > 6 || len(m.Counting["same"]) > 2*maxCount || len(m.Counting["steady"]) != 6 {
		t.Errorf("%d, %d and %d times kept", len(m.Counting["k"]), len(m.Counting["same"]), len(m.Counting["steady"]))
	}
	for i := range 3 * maxActors {
		m.count(strconv.Itoa(i), start, 1, time.Minute)
	}
	if len(m.Quiet) > maxActors {
		t.Errorf("quiet %d", len(m.Quiet))
	}
}

func TestLongFieldsAreCut(t *testing.T) {
	long := make([]byte, 100_000)
	for i := range long {
		long[i] = 'x'
	}
	ev := failed("1", 0)
	ev.Actor, ev.Target, ev.UserAgent = string(long), "é"+string(long), string(long)
	got := newEngine(every(), "", clock(start)).handle(ev)
	if len(got) != 1 {
		t.Fatal("no alert")
	}
	a := got[0].Activity
	if len(a.Actor) > maxField+3 || len(a.Target) > maxField+3 || len(a.UserAgent) > maxField+3 || len(got[0].Message) > 2_000 {
		t.Errorf("actor %d, target %d, message %d", len(a.Actor), len(a.Target), len(got[0].Message))
	}
}

func TestAlert(t *testing.T) {
	e := newEngine(every(), "", clock(start))
	ev := failed("1", -1)
	ev.Actor, ev.Target = "bad\x1b[2Jactor", "thing‮"
	got := e.handle(ev)
	a := got[0]
	want := "seen: bad?[2Jactor called s3.amazonaws.com:GetObject on thing? (the call failed)"
	if a.Message != want || a.Source != "aws:111122223333" || a.Severity != "LOW" || a.RuleID != "EVERY" ||
		!a.Event.Timestamp.Equal(ev.Time) || a.BlastRadius == nil {
		t.Errorf("%+v %q", a, a.Message)
	}
	odd := failed("3", 0)
	odd.Action = "s3.amazonaws.com:\x1b[2J"
	if got := newEngine(every(), "", clock(start)).handle(odd); strings.Contains(got[0].Message, "\x1b") {
		t.Errorf("message = %q", got[0].Message)
	}
	// The alert holds its own copy.
	*ev.Succeeded = true
	if *a.Activity.Succeeded {
		t.Error("the alert shares the event's values")
	}
	if got := newEngine(every(), "aws:given", clock(start)).handle(failed("2", 0)); got[0].Source != "aws:given" {
		t.Errorf("source = %q", got[0].Source)
	}
}
