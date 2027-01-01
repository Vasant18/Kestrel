package azure

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
)

// atOnce is how many details are asked for at the same time.
const atOnce = 8

// client sends the listed operations with the right token.
type client struct {
	cloud    *cloud
	http     *fetch.Client
	endpoint *url.URL // for tests and emulators: receives every request
	source   tokenSource

	mu     sync.Mutex
	tokens map[string]token // by resource
}

type token struct {
	value   string
	expires time.Time // zero when the source did not say
}

func (t token) fresh(now time.Time) bool {
	return t.value != "" && (t.expires.IsZero() || now.Add(5*time.Minute).Before(t.expires))
}

func (c *client) token(ctx context.Context, resource string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.tokens[resource]; t.fresh(time.Now()) {
		return t.value, nil
	}
	t, err := c.source(ctx, resource)
	if err != nil {
		return "", err
	}
	if t.value == "" || strings.ContainsAny(t.value, "\r\n ") {
		return "", errors.New("azure: the sign-in gave no usable token")
	}
	c.tokens[resource] = t
	return t.value, nil
}

// redirect sends a request to the test endpoint. It runs after the gate has
// seen the real address, and the Host header keeps naming it.
func (c *client) redirect(r *http.Request) {
	if c.endpoint != nil {
		r.URL.Scheme, r.URL.Host = c.endpoint.Scheme, c.endpoint.Host
	}
}

// send sends one operation that carries the token of resource.
func (c *client) send(ctx context.Context, op, resource string, r *http.Request) ([]byte, error) {
	bearer, err := c.token(ctx, resource)
	if err != nil {
		return nil, err
	}
	data, _, err := c.http.Do(ctx, op, r, func(q *http.Request) error {
		q.Header.Set("Authorization", "Bearer "+bearer)
		c.redirect(q)
		return nil
	})
	return data, err
}

// armURL is the address of a path of the resource manager. path is a resource
// id as the service gave it, so each segment is escaped here.
func (c *client) armURL(path, version string, query url.Values) *url.URL {
	q := url.Values{"api-version": {version}}
	for k, v := range query {
		q[k] = v
	}
	return &url.URL{Scheme: "https", Host: c.cloud.arm, Path: path, RawQuery: q.Encode()}
}

// get reads one resource into out.
func (c *client) get(ctx context.Context, op, path, version string, out any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.armURL(path, version, nil).String(), nil)
	if err != nil {
		return fmt.Errorf("%s: the address can not be built", op)
	}
	data, err := c.send(ctx, op, c.cloud.armResource(), r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: the answer could not be read", op)
	}
	return nil
}

// pages reads a list page by page. The link to the next page is followed only
// on the resource manager, which the token is for. What was read before a
// failure is returned with it.
func pages[T any](ctx context.Context, c *client, op, path, version string, query url.Values) ([]T, error) {
	next := c.armURL(path, version, query)
	base := *next
	var out []T
	var guard fetch.Pages
	for {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			return out, fmt.Errorf("%s: the address can not be built", op)
		}
		data, err := c.send(ctx, op, c.cloud.armResource(), r)
		if err != nil {
			return out, err
		}
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := json.Unmarshal(data, &page); err != nil {
			return out, fmt.Errorf("%s: the answer could not be read", op)
		}
		out = append(out, page.Value...)
		if page.NextLink == "" {
			return out, nil
		}
		if err := guard.Next(page.NextLink); err != nil {
			return out, fmt.Errorf("%s: %w", op, err)
		}
		if next, err = fetch.SameHost(&base, page.NextLink); err != nil {
			return out, fmt.Errorf("%s: %w", op, err)
		}
	}
}

// explain reads the error bodies of the resource manager, the sign-in service
// and the blob service.
func explain(status int, _ http.Header, body []byte) fetch.Problem {
	var p fetch.Problem
	var arm struct {
		Error       json.RawMessage `json:"error"`
		Description string          `json:"error_description"`
		Code        string          `json:"code"`
		Message     string          `json:"message"`
	}
	if json.Unmarshal(body, &arm) == nil {
		var inner struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		var text string
		switch {
		case json.Unmarshal(arm.Error, &inner) == nil && inner.Code != "":
			p.Code, p.Message = inner.Code, inner.Message
		case json.Unmarshal(arm.Error, &text) == nil && text != "":
			p.Code, p.Message = text, arm.Description
		default:
			p.Code, p.Message = arm.Code, arm.Message
		}
	} else {
		var blob struct {
			XMLName xml.Name `xml:"Error"`
			Code    string
			Message string
		}
		if xml.Unmarshal(body, &blob) == nil {
			p.Code, p.Message = blob.Code, blob.Message
		}
	}
	switch p.Code {
	// NoRegisteredProviderFound is not among these: it is also the answer to an
	// API version or a region the service does not have.
	case "MissingSubscriptionRegistration", "SubscriptionNotRegistered", "DisallowedProvider", "InvalidResourceNamespace":
		p.Kind = fetch.Off
	case "ResourceNotFound", "ParentResourceNotFound", "ResourceGroupNotFound", "NotFound":
		p.Kind = fetch.Missing
	case "AuthorizationFailed", "AuthorizationPermissionMismatch":
		p.Kind = fetch.Denied
	}
	if status == http.StatusTooManyRequests {
		p.Kind = fetch.Throttled
	}
	return p
}
