package aws

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	eventsPerPage = 50 // the most LookupEvents gives
	maxEventPages = 40 // for each search of a region
	// LookupEvents allows two requests a second in a region.
	eventPace = time.Second / 2
)

type eventFound struct {
	events   []model.ActivityEvent
	answered bool
	failed   error
}

// Events returns the changes and console sign-ins of the account since a time,
// from the last 90 days that CloudTrail keeps. The second value says what could
// not be read.
func (c *Collector) Events(ctx context.Context, since time.Time) ([]model.ActivityEvent, []string, error) {
	s := &scan{Collector: c, region: c.region}
	s.gaps.Prefix = "aws"
	regions := s.discoverRegions(ctx)
	// Events of services without a region, such as IAM, are recorded in one.
	if global := c.client.part.iamRegion; !slices.Contains(regions, global) {
		regions = append(regions, global)
	}
	until := c.now()
	found := gather(ctx, regions, func(ctx context.Context, region string) eventFound {
		return s.lookup(ctx, region, since, until)
	})
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var out []model.ActivityEvent
	var failed error
	answered := false
	seen := map[string]bool{}
	for _, f := range found {
		answered = answered || f.answered
		failed = cmp.Or(failed, f.failed)
		for _, e := range f.events {
			if e.ID == "" || !seen[e.ID] {
				seen[e.ID] = true
				out = append(out, e)
			}
		}
	}
	if !answered && failed != nil {
		return nil, s.gaps.Warnings(), failed
	}
	slices.SortStableFunc(out, func(a, b model.ActivityEvent) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.ID, b.ID))
	})
	return out, s.gaps.Warnings(), nil
}

// lookup reads the events of one region. It asks for writes and for console
// sign-ins, which CloudTrail can only search for one at a time.
func (s *scan) lookup(ctx context.Context, region string, since, until time.Time) eventFound {
	var out eventFound
	unread, requests := 0, 0
	for _, attribute := range [][2]string{{"ReadOnly", "false"}, {"EventName", "ConsoleLogin"}} {
		page := 0
		err := pages(ctx, func(token string) (string, error) {
			if requests++; requests > 1 {
				if err := s.sleep(ctx, eventPace); err != nil {
					return "", err
				}
			}
			body := map[string]any{
				"LookupAttributes": []map[string]string{{"AttributeKey": attribute[0], "AttributeValue": attribute[1]}},
				"StartTime":        since.Unix(), "EndTime": until.Unix(), "MaxResults": eventsPerPage,
			}
			if token != "" {
				body["NextToken"] = token
			}
			var answer struct {
				Events []struct {
					Raw string `json:"CloudTrailEvent"`
				}
				NextToken string
			}
			if err := s.client.json(ctx, request{op: "cloudtrail:LookupEvents", region: region, body: body}, &answer); err != nil {
				return "", err
			}
			out.answered = true
			for _, e := range answer.Events {
				event, err := parseEvent([]byte(e.Raw))
				if err != nil {
					unread++
					continue
				}
				out.events = append(out.events, event)
			}
			if page++; page >= maxEventPages && answer.NextToken != "" {
				// The newest events come first.
				s.gaps.Say("%s has more than %d events to read with %s %s; the older ones were not read",
					region, maxEventPages*eventsPerPage, attribute[0], attribute[1])
				return "", nil
			}
			return answer.NextToken, nil
		})
		if err != nil {
			s.fail("cloudtrail:LookupEvents", "regions", region, err)
			out.failed = err
		}
	}
	if unread > 0 {
		s.gaps.Say("%d events of %s could not be read", unread, region)
	}
	return out
}
