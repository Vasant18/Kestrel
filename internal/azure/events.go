package azure

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	activityVersion = "2015-04-01"
	// The activity log keeps 90 days.
	activityKept = 90 * 24 * time.Hour
)

const (
	claimObjectID = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	claimMethods  = "http://schemas.microsoft.com/claims/authnmethodsreferences"
)

type text struct {
	Value string `json:"value"`
}

type activity struct {
	ID         string            `json:"eventDataId"`
	Time       string            `json:"eventTimestamp"`
	Caller     string            `json:"caller"`
	Operation  text              `json:"operationName"`
	Status     text              `json:"status"`
	Category   text              `json:"category"`
	ResourceID string            `json:"resourceId"`
	Claims     map[string]string `json:"claims"`
	Request    *struct {
		Address string `json:"clientIpAddress"`
	} `json:"httpRequest"`
}

// Action writes an operation name the way activity rules match it: the resource
// provider, a colon and the rest, all in lower case, such as
// "microsoft.authorization:roleassignments/write".
func action(operation string) string {
	namespace, rest, _ := strings.Cut(strings.ToLower(model.Short(operation, maxImage)), "/")
	return namespace + ":" + rest
}

// Events returns the administrative and policy entries of the activity log
// since a time, oldest first. Request and response bodies are not read.
func (c *Collector) Events(ctx context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
	const op = "Microsoft.Insights/eventtypes/values/list"
	var warnings []string
	now := time.Now().UTC()
	if oldest := now.Add(-activityKept + time.Hour); since.Before(oldest) {
		warnings = append(warnings, "azure: the activity log keeps 90 days; what is older can not be read")
		since = oldest
	}
	query := url.Values{
		"$filter": {fmt.Sprintf("eventTimestamp ge '%s' and eventTimestamp le '%s'",
			since.UTC().Format(time.RFC3339), now.Format(time.RFC3339))},
	}
	all, err := pages[activity](ctx, c.c, op,
		"/subscriptions/"+c.source.ID+"/providers/Microsoft.Insights/eventtypes/management/values", activityVersion, query)
	if err != nil {
		if len(all) == 0 {
			return nil, warnings, fmt.Errorf("azure: the activity log could not be read: %w", err)
		}
		warnings = append(warnings, "azure: only a part of the activity log was read: "+model.Short(err.Error(), 400))
	}
	var out []model.ActivityEvent
	unusable := 0
	for _, a := range all {
		switch e, ok := c.event(a); {
		case ok:
			out = append(out, e)
		case a.unusable():
			unusable++
		}
	}
	if unusable > 0 {
		warnings = append(warnings, fmt.Sprintf("azure: %d entries of the activity log have no id, time or operation and were left out", unusable))
	}
	slices.SortStableFunc(out, func(a, b model.ActivityEvent) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.ID, b.ID))
	})
	return out, warnings, nil
}

// wanted says whether an entry is of a kind that is read. One that names no
// category is kept, or it could be dropped without anyone knowing.
func (a activity) wanted() bool {
	return a.Category.Value == "" || a.Category.Value == "Administrative" || a.Category.Value == "Policy"
}

// unusable reports a wanted entry that lacks what an event needs.
func (a activity) unusable() bool {
	_, err := time.Parse(time.RFC3339, a.Time)
	return a.wanted() && (err != nil || a.ID == "" || a.Operation.Value == "")
}

// event turns one entry into the common form. An operation is logged when it
// starts and when it ends; only the end is an event.
func (c *Collector) event(a activity) (model.ActivityEvent, bool) {
	if !a.wanted() || a.unusable() {
		return model.ActivityEvent{}, false
	}
	at, _ := time.Parse(time.RFC3339, a.Time)
	var succeeded *bool
	switch a.Status.Value {
	case "Succeeded":
		succeeded = ptr(true)
	case "Failed":
		succeeded = ptr(false)
	case "Started", "Accepted", "Start":
		return model.ActivityEvent{}, false
	}
	e := model.ActivityEvent{
		ID: model.Short(a.ID, maxName), Provider: model.SourceAzure, Account: c.source.ID,
		Action: action(a.Operation.Value), Time: at.UTC(), Succeeded: succeeded,
		Target: model.Short(strings.ToLower(a.ResourceID), 1024),
		Actor:  model.Short(a.Caller, maxName),
	}
	if id := strings.ToLower(a.Claims[claimObjectID]); guid.MatchString(id) {
		e.Actor = rbac.NodeID(id)
	}
	// A person is named by a sign-in name, an application by an id.
	switch {
	case a.Claims["idtyp"] == "app" || guid.MatchString(a.Caller):
		e.ActorKind = model.IdentityServiceAccount
	case strings.Contains(a.Caller, "@"):
		e.ActorKind = model.IdentityUser
		if methods := a.Claims[claimMethods]; methods != "" {
			e.MFA = ptr(slices.Contains(strings.Split(methods, ","), "mfa"))
		}
	}
	if a.Request != nil {
		e.SourceAddress = model.Short(a.Request.Address, 64)
	}
	return e, true
}
