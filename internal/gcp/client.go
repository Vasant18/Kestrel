package gcp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

// client sends the operations of the two lists and nothing else.
type client struct {
	api      *fetch.Client // the operations of a scan, signed with the token
	signIn   *fetch.Client // the requests that get a token
	endpoint *url.URL      // receives every request instead of Google, in tests
	token    *tokenSource
	quota    string // project the calls are counted against, "" for the credential's own

	// reads counts the operations of a scan that were answered.
	reads atomic.Int64

	// The ids of the scanned project, to tell its disabled services from the
	// quota project's.
	own atomic.Pointer[[]string]
}

// guard may refuse a request before it leaves. Tests set it so that nothing can
// reach beyond this machine.
var guard func(*http.Request) error

func newClient(endpoint string) (*client, error) {
	c := &client{}
	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || !loopbackHost(u.Hostname()) || u.User != nil {
			return nil, errors.New("gcp: the test endpoint must be a loopback URL")
		}
		c.endpoint = u
	}
	gate := func(list []operation) fetch.Gate {
		return func(name string, r *http.Request) error {
			// Host names the service; the address differs only for a test endpoint.
			host := r.Host
			if host == "" {
				host = r.URL.Host
			}
			switch {
			case c.endpoint != nil && r.URL.Host != c.endpoint.Host:
				return errors.New("the address is not the test endpoint")
			case c.endpoint == nil && r.URL.Host != host:
				return errors.New("the address and the host differ")
			case c.endpoint == nil && r.URL.Scheme != "https" && host != metadataHost:
				return errors.New("only the metadata service is asked without TLS")
			}
			if err := allow(list, name, r.Method, host, r.URL.EscapedPath()); err != nil {
				return err
			}
			if guard != nil {
				return guard(r)
			}
			return nil
		}
	}
	c.api = fetch.New(fetch.Options{Gate: gate(operations), Explain: c.explain, Loopback: c.endpoint != nil})
	c.signIn = fetch.New(fetch.Options{Gate: gate(signInOperations), Explain: c.explain, Loopback: c.endpoint != nil, Tries: 2})
	return c, nil
}

func loopbackHost(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// request builds a request for a host of Google. path is already escaped.
func (c *client) request(ctx context.Context, method, host, path string, query url.Values, body []byte) (*http.Request, error) {
	scheme := "https"
	if host == metadataHost {
		scheme = "http"
	}
	address := scheme + "://" + host
	if c.endpoint != nil {
		address = c.endpoint.Scheme + "://" + c.endpoint.Host
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, address+path, reader)
	if err != nil {
		return nil, errors.New("a name from an answer can not be put in an address")
	}
	r.Host = host
	return r, nil
}

// send performs one operation with the access token.
func (c *client) send(ctx context.Context, op, method, host, path string, query url.Values, body []byte, header http.Header) ([]byte, error) {
	r, err := c.request(ctx, method, host, path, query, body)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		r.Header[k] = v
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	data, _, err := c.api.Do(ctx, op, r, func(q *http.Request) error {
		token, err := c.token.get(q.Context())
		if err != nil {
			return err
		}
		q.Header.Set("Authorization", "Bearer "+token)
		if c.quota != "" {
			q.Header.Set("X-Goog-User-Project", c.quota)
		}
		return nil
	})
	if err == nil {
		c.reads.Add(1)
	}
	return data, err
}

func (c *client) getJSON(ctx context.Context, op, host, path string, query url.Values, out any) error {
	data, err := c.send(ctx, op, http.MethodGet, host, path, query, nil, nil)
	if err != nil {
		return err
	}
	return decode(op, data, out)
}

func (c *client) postJSON(ctx context.Context, op, host, path string, query url.Values, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	data, err := c.send(ctx, op, http.MethodPost, host, path, query, body, nil)
	if err != nil {
		return err
	}
	return decode(op, data, out)
}

// decode reads an answer. An error of the parser can quote the answer, so only
// its kind is kept.
func decode(op string, data []byte, out any) error {
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: the answer is not the JSON that was expected", op)
	}
	return nil
}

// list reads every page of a list whose items are in the field.
func list[T any](ctx context.Context, c *client, op, host, path string, query url.Values, field string) ([]T, error) {
	var out []T
	err := pages(ctx, c, op, host, path, query, func(page map[string]json.RawMessage) error {
		var items []T
		if raw, ok := page[field]; ok {
			if err := decode(op, raw, &items); err != nil {
				return err
			}
		}
		out = append(out, items...)
		return nil
	})
	return out, err
}

// partial is an answer that says it leaves something out.
type partial struct{ missing []string }

func (p *partial) Error() string {
	slices.Sort(p.missing)
	p.missing = slices.Compact(p.missing)
	shown := p.missing[:min(len(p.missing), 5)]
	return "the answer is not all of it; not reached: " + strings.Join(shown, ", ")
}

// leftOut reads what a page says it could not get: most APIs name what they did
// not reach in "unreachable", Cloud SQL in its warnings.
func leftOut(page map[string]json.RawMessage) []string {
	var out []string
	var unreachable []string
	if raw, ok := page["unreachable"]; ok {
		if json.Unmarshal(raw, &unreachable) != nil {
			out = append(out, "something of an unknown form")
		}
		for _, u := range unreachable {
			out = append(out, model.Short(u, 100))
		}
	}
	var warnings []struct {
		Code   string `json:"code"`
		Region string `json:"region"`
	}
	if raw, ok := page["warnings"]; ok && json.Unmarshal(raw, &warnings) == nil {
		for _, w := range warnings {
			if w.Code == "REGION_UNREACHABLE" || w.Code == "MAX_RESULTS_EXCEEDS_LIMIT" {
				out = append(out, model.Short(cmp.Or(w.Region, w.Code), 100))
			}
		}
	}
	return out
}

// pages calls each with the fields of every page. An answer that leaves
// something out is read to its end and then told as an error.
func pages(ctx context.Context, c *client, op, host, path string, query url.Values, each func(map[string]json.RawMessage) error) error {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	var seen fetch.Pages
	var missing []string
	for {
		var page map[string]json.RawMessage
		if err := c.getJSON(ctx, op, host, path, q, &page); err != nil {
			return err
		}
		if err := each(page); err != nil {
			return err
		}
		missing = append(missing, leftOut(page)...)
		var token string
		if raw, ok := page["nextPageToken"]; ok {
			if err := decode(op, raw, &token); err != nil {
				return err
			}
		}
		if token == "" {
			if len(missing) > 0 {
				return &partial{missing}
			}
			return nil
		}
		if err := seen.Next(token); err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
		q.Set("pageToken", token)
	}
}

// errorBody is how Google's APIs say what went wrong.
type errorBody struct {
	Error struct {
		Code    any    `json:"code"`
		Status  string `json:"status"`
		Message string `json:"message"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Details []struct {
			Reason   string            `json:"reason"`
			Metadata map[string]string `json:"metadata"`
		} `json:"details"`
	} `json:"error"`
}

const (
	codeDisabled      = "SERVICE_DISABLED"
	codeQuotaDisabled = "SERVICE_DISABLED_IN_QUOTA_PROJECT"
)

func (c *client) explain(status int, _ http.Header, body []byte) fetch.Problem {
	var e errorBody
	if json.Unmarshal(body, &e) != nil {
		// The token services answer {"error":"invalid_grant","error_description":"…"}.
		var o struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &o)
		return fetch.Problem{Code: o.Error, Message: o.Description}
	}
	p := fetch.Problem{Code: e.Error.Status, Message: e.Error.Message}
	if len(e.Error.Errors) > 0 && e.Error.Errors[0].Reason != "" {
		p.Code = e.Error.Errors[0].Reason
	}
	consumer := ""
	for _, d := range e.Error.Details {
		if d.Reason != "" {
			p.Code, consumer = d.Reason, d.Metadata["consumer"]
			break
		}
	}
	switch p.Code {
	case codeDisabled, "accessNotConfigured":
		p.Code, p.Kind = codeDisabled, fetch.Off
		if own := c.own.Load(); own != nil && consumer != "" && !slices.Contains(*own, strings.TrimPrefix(consumer, "projects/")) {
			// Off for the project the call is counted against says nothing
			// about the scanned one.
			p.Code, p.Kind = codeQuotaDisabled, fetch.Other
		}
	case "rateLimitExceeded", "userRateLimitExceeded", "RATE_LIMIT_EXCEEDED":
		p.Kind = fetch.Throttled
	}
	return p
}

// tokenSource keeps an access token and gets another shortly before it ends.
type tokenSource struct {
	mu    sync.Mutex
	fetch func(context.Context) (accessToken, error)
	now   accessToken
}

func (t *tokenSource) get(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.now.value == "" || time.Until(t.now.expires) < 2*time.Minute {
		next, err := t.fetch(ctx)
		if err != nil {
			return "", err
		}
		t.now = next
	}
	return t.now.value, nil
}
