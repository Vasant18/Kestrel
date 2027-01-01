package gcp

// The audit log.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

// maxEventPages of a thousand entries each are read at one time.
var maxEventPages = 100

type logEntry struct {
	Time     time.Time `json:"timestamp"`
	InsertID string    `json:"insertId"`
	// Set on the entries of an operation that takes a while.
	Operation struct {
		First bool `json:"first"`
		Last  bool `json:"last"`
	} `json:"operation"`
	Resource struct {
		Labels map[string]string `json:"labels"`
	} `json:"resource"`
	// Request and response bodies are in here too; they are not read.
	Payload struct {
		Service  string `json:"serviceName"`
		Method   string `json:"methodName"`
		Resource string `json:"resourceName"`
		Auth     struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
		Request struct {
			IP    string `json:"callerIp"`
			Agent string `json:"callerSuppliedUserAgent"`
		} `json:"requestMetadata"`
		Status *struct {
			Code int `json:"code"`
		} `json:"status"`
	} `json:"protoPayload"`
}

// Events reads the Admin Activity audit log since a time, newest first: when
// there is more than one reading takes, the older entries are the ones left out.
// The second result says what could not be read.
func (c *Collector) Events(ctx context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
	id := c.project.ProjectID // checked against projectName, so it can not change the filter
	request := map[string]any{
		"resourceNames": []string{"projects/" + id},
		"filter": fmt.Sprintf("logName=\"projects/%s/logs/cloudaudit.googleapis.com%%2Factivity\" AND timestamp>=%q",
			id, since.UTC().Format(time.RFC3339Nano)),
		"orderBy":  "timestamp desc",
		"pageSize": 1000,
	}
	var out []model.ActivityEvent
	var seen fetch.Pages
	for page := 1; ; page++ {
		var answer struct {
			Entries []logEntry `json:"entries"`
			Next    string     `json:"nextPageToken"`
		}
		err := c.c.postJSON(ctx, "logging.entries.list", "logging.googleapis.com", "/v2/entries:list", nil, request, &answer)
		if err != nil {
			switch {
			case fetch.KindOf(err) == fetch.Off:
				// Nothing was read, which is not the same as nothing happened.
				return nil, nil, fmt.Errorf("gcp: the audit log could not be read, the Logging API is not turned on: %w", err)
			case page == 1 || ctx.Err() != nil:
				return nil, nil, fmt.Errorf("gcp: the audit log could not be read: %w", err)
			}
			return out, []string{"gcp: the rest of the audit log was not read: " + model.Short(err.Error(), 300)}, nil
		}
		for i := range answer.Entries {
			if e := &answer.Entries[i]; !e.onlyStart() {
				out = append(out, activity(id, e))
			}
		}
		if answer.Next == "" {
			return out, nil, nil
		}
		err = seen.Next(answer.Next)
		if err == nil && page >= maxEventPages {
			err = errors.New("the audit log holds more than one reading takes; the older entries were not read")
		}
		if err != nil {
			return out, []string{"gcp: " + err.Error()}, nil
		}
		request["pageToken"] = answer.Next
	}
}

// onlyStart reports the first of the two entries of a long operation, which is
// left out so that one change is one event. The entry at the end is the one
// kept, because it says how the operation went. An entry with neither mark, or
// with both, is a whole call. A start that already failed has no end to come.
func (e *logEntry) onlyStart() bool {
	failed := e.Payload.Status != nil && e.Payload.Status.Code != 0
	return e.Operation.First && !e.Operation.Last && !failed
}

func activity(project string, e *logEntry) model.ActivityEvent {
	p := &e.Payload
	ok := p.Status == nil || p.Status.Code == 0
	out := model.ActivityEvent{
		ID: model.Short(e.InsertID, 200), Provider: model.SourceGCP, Account: project,
		Region:        model.Short(cmp.Or(e.Resource.Labels["location"], e.Resource.Labels["zone"], e.Resource.Labels["region"]), 64),
		Action:        model.Short(p.Service, 100) + ":" + model.Short(p.Method, 200),
		SourceAddress: model.Short(p.Request.IP, 100), UserAgent: model.Short(p.Request.Agent, 300),
		Time: e.Time.UTC(), Succeeded: &ok,
	}
	if out.ID == "" {
		out.ID = e.Time.UTC().Format(time.RFC3339Nano) + " " + out.Action
	}
	email := strings.ToLower(p.Auth.Email)
	switch {
	case emailAddress.MatchString(email) && strings.HasSuffix(email, ".gserviceaccount.com"):
		out.Actor, out.ActorKind = serviceAccountNode(email), model.IdentityServiceAccount
	case emailAddress.MatchString(email):
		out.Actor, out.ActorKind = memberNode(typeUser, email), model.IdentityUser
	default:
		out.Actor = model.Short(cmp.Or(p.Auth.Email, p.Auth.Subject), 300)
	}
	if p.Resource != "" {
		out.Target = "//" + model.Short(p.Service, 100) + "/" + model.Short(p.Resource, 500)
	}
	return out
}
