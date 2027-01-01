package activity_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/activity"
	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type sink struct{ alerts []model.EnrichedAlert }

func (s *sink) SendFindings(context.Context, []model.Finding) error { return nil }

func (s *sink) SendAlert(_ context.Context, a model.EnrichedAlert) error {
	s.alerts = append(s.alerts, a)
	return nil
}

var at = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// line is one entry of an audit log as the API server writes it.
func line(id string, minute int, stage, verb, user, resource, sub string, code int) []byte {
	return fmt.Appendf(nil, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":%q,"stage":%q,`+
		`"requestURI":"/api/v1/namespaces/shop/%s","verb":%q,"user":{"username":%q},"sourceIPs":["192.0.2.9"],`+
		`"objectRef":{"resource":%q,"subresource":%q,"namespace":"shop","name":"web"},`+
		`"responseStatus":{"code":%d},"stageTimestamp":%q}`,
		id, stage, resource, verb, user, resource, sub, code, at.Add(time.Duration(minute)*time.Minute).Format(time.RFC3339Nano))
}

// The rules match what the Kubernetes reader makes of an audit log.
func TestFollowAnAuditLog(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	lines := [][]byte{
		line("1", 0, "ResponseStarted", "create", "jane", "pods", "exec", 101),
		line("1", 0, "ResponseComplete", "create", "jane", "pods", "exec", 101),
		line("2", 1, "ResponseComplete", "list", "system:anonymous", "secrets", "", 200),
		line("3", 2, "ResponseComplete", "create", "system:serviceaccount:shop:ci", "clusterrolebindings", "", 201),
		line("4", 3, "ResponseComplete", "get", "jane", "pods", "", 200),
	}
	state := ""
	out := &sink{}
	follow := func(lines [][]byte, end error) (activity.Result, error) {
		return activity.Follow(context.Background(), activity.Options{
			Rules: set, Notifiers: []model.Notifier{out},
			Now:  func() time.Time { return at.Add(time.Hour) },
			Load: func(context.Context) (string, error) { return state, nil },
			Save: func(_ context.Context, s string) error { state = s; return nil },
		}, func(_ context.Context, emit func(model.ActivityEvent) error) error {
			for _, l := range lines {
				ev, ok, err := kube.ParseAudit(l)
				if err != nil {
					t.Fatal(err)
				}
				if !ok {
					continue
				}
				if err := emit(kube.InCluster("cluster-1", ev)); err != nil {
					return err
				}
			}
			return end
		})
	}

	r, err := follow(lines, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range out.alerts {
		got = append(got, a.RuleID)
	}
	// The exec of the first two lines is one request.
	want := []string{"CLOUD-K8S-002", "CLOUD-K8S-001", "CLOUD-K8S-004", "CLOUD-K8S-005"}
	if !slices.Equal(got, want) || r.Duplicates != 1 || r.Incomplete {
		t.Errorf("rules %v, %+v", got, r)
	}
	if a := out.alerts[3]; a.Source != "kubernetes:cluster-1" || !strings.Contains(a.Activity.Actor, "serviceaccount") {
		t.Errorf("alert = %+v", a.Activity)
	}

	// Reading the file from its start again raises only what is new.
	out.alerts = nil
	more := append(slices.Clone(lines), line("5", 40, "ResponseComplete", "create", "jane", "pods", "exec", 101))
	if _, err := follow(more, nil); err != nil {
		t.Fatal(err)
	}
	if len(out.alerts) != 1 || out.alerts[0].Activity.ID != "5" {
		t.Errorf("second run: %d alerts", len(out.alerts))
	}
	out.alerts = nil
	r, err = follow(more, errors.New("the file went away"))
	if err == nil || !r.Incomplete || len(out.alerts) != 0 || r.Duplicates != 5 {
		t.Errorf("third run: %v, %+v, %d alerts", err, r, len(out.alerts))
	}
}
