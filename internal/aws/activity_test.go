package aws

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func trailEvent(id, name, at string) string {
	raw, _ := json.Marshal(map[string]any{
		"eventID": id, "eventTime": at, "eventSource": "iam.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
		"userIdentity": map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/a", "accountId": testAccount},
	})
	quoted, _ := json.Marshal(string(raw))
	return `{"CloudTrailEvent":` + string(quoted) + `}`
}

func lookup(t *testing.T, answers map[string]reply, since time.Time) (*fake, []string, []string, []time.Duration, error) {
	t.Helper()
	f, c, err := signInWith(t, testEnv, answers, func(o *Options) { o.Regions = []string{"eu-west-1"} })
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c.now = func() time.Time { return testNow }
	// Regions are read side by side.
	var mu sync.Mutex
	c.sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		return nil
	}
	events, warnings, err := c.Events(context.Background(), since)
	var ids []string
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	return f, ids, warnings, waits, err
}

func TestEvents(t *testing.T) {
	since := testNow.Add(-time.Hour)
	answers := map[string]reply{
		"cloudtrail:LookupEvents@eu-west-1": ok(`{"Events":[` + trailEvent("b", "CreateUser", "2026-06-01T11:30:00Z") + `,` + trailEvent("a", "DeleteUser", "2026-06-01T11:10:00Z") + `]}`),
		"cloudtrail:LookupEvents@us-east-1": ok(`{"Events":[` + trailEvent("c", "ConsoleLogin", "2026-06-01T11:50:00Z") + `,{"CloudTrailEvent":"not a record"}]}`),
	}
	f, ids, warnings, waits, err := lookup(t, answers, since)
	if err != nil {
		t.Fatal(err)
	}
	// Each event once, oldest first, although both searches found it.
	if !slices.Equal(ids, []string{"a", "b", "c"}) {
		t.Errorf("events %v", ids)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "2 events of us-east-1 could not be read") {
		t.Errorf("warnings %v", warnings)
	}
	asked := map[string][]string{}
	for _, c := range f.asked("cloudtrail:LookupEvents") {
		a := c.body["LookupAttributes"].([]any)[0].(map[string]any)
		asked[c.region] = append(asked[c.region], a["AttributeKey"].(string)+"="+a["AttributeValue"].(string))
		if c.body["StartTime"].(float64) != float64(since.Unix()) || c.body["MaxResults"].(float64) != 50 {
			t.Errorf("%v", c.body)
		}
	}
	// The region of global services is asked as well as the scanned one.
	want := []string{"ReadOnly=false", "EventName=ConsoleLogin"}
	if !slices.Equal(asked["eu-west-1"], want) || !slices.Equal(asked["us-east-1"], want) || len(asked) != 2 {
		t.Errorf("asked %v", asked)
	}
	// Two requests a second in a region.
	if len(waits) != 2 || waits[0] != 500*time.Millisecond {
		t.Errorf("waits %v", waits)
	}
}

func TestEventsAreBounded(t *testing.T) {
	f, ec, err := signInWith(t, testEnv, nil, func(o *Options) { o.Regions = []string{"us-east-1"} })
	if err != nil {
		t.Fatal(err)
	}
	ec.sleep = func(context.Context, time.Duration) error { return nil }
	// Every page names a next one.
	n := 0
	f.next = func(c received) (reply, bool) {
		if c.op != "LookupEvents" {
			return reply{}, false
		}
		n++
		return ok(`{"Events":[],"NextToken":"` + strings.Repeat("x", n) + `"}`), true
	}
	_, warnings, err := ec.Events(context.Background(), testNow.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(f.asked("cloudtrail:LookupEvents")); got != 2*maxEventPages {
		t.Errorf("%d pages", got)
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "the older ones were not read") {
		t.Errorf("warnings %v", warnings)
	}
}

func TestEventsRefused(t *testing.T) {
	_, ids, warnings, _, err := lookup(t, map[string]reply{"cloudtrail:LookupEvents": failure(400, "AccessDeniedException")}, testNow)
	if err == nil || len(ids) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "cloudtrail:LookupEvents was denied for 2 regions") {
		t.Errorf("%v %v %v", err, ids, warnings)
	}
	// One region that answers is something to report.
	_, _, warnings, _, err = lookup(t, map[string]reply{"cloudtrail:LookupEvents@eu-west-1": failure(400, "AccessDeniedException")}, testNow)
	if err != nil || len(warnings) != 1 {
		t.Errorf("%v %v", err, warnings)
	}
}
