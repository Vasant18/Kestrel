// Package kube reads a Kubernetes cluster without changing it: what runs, what
// is reachable, and what each service account may do.
package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	pageSize    = 500
	maxObjects  = 100_000 // of one kind
	maxRestarts = 3       // of a list whose page token ran out
)

// Options say which cluster to read and how to sign in.
type Options struct {
	Kubeconfig string // a file; empty follows KUBECONFIG, the pod's account and then ~/.kube/config
	Context    string // empty means the current context
	// SecretNames lists the names of secrets. The right to do that is also the
	// right to read their values, so it is off unless asked for.
	SecretNames bool
	SampleData  bool // there are no object stores to sample in a cluster
	Getenv      func(string) string
	Home        string
	Endpoint    string // for tests: a loopback URL that receives every request
	// Run runs a credential plugin; nil runs the real program. The variables
	// the kubeconfig sets for it are given by ExecEnv(ctx).
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)

	serviceDir string // of the pod's account, for tests
}

// Collector reads one cluster.
type Collector struct {
	o       Options
	session *session
	base    *url.URL
	http    *fetch.Client
	cluster string // the UID of the kube-system namespace
}

var clusterID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// New signs in and finds out which cluster this is.
func New(ctx context.Context, o Options) (*Collector, error) {
	s, err := signIn(ctx, o)
	if err != nil {
		return nil, err
	}
	c := &Collector{o: o, session: s, base: s.server}
	if o.Endpoint != "" {
		u, err := url.Parse(o.Endpoint)
		if err != nil || !isLoopback(u.Hostname()) {
			return nil, errors.New("kubernetes: the test endpoint is not on this machine")
		}
		c.base = u
	}
	c.http = fetch.New(fetch.Options{
		Gate: gate(c.base, o.SecretNames), Explain: explain,
		TLS: s.tls, Loopback: o.Endpoint != "",
	})
	namespaces, err := listAll[namespace](ctx, c, "namespaces")
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	for _, n := range namespaces {
		if n.Metadata.Name == "kube-system" && clusterID.MatchString(n.Metadata.UID) {
			c.cluster = n.Metadata.UID
		}
	}
	if c.cluster == "" {
		return nil, errors.New("kubernetes: the kube-system namespace has no id to tell this cluster from others")
	}
	return c, nil
}

// Source is the cluster that is read.
func (c *Collector) Source() model.Source {
	return model.Source{Kind: model.SourceKubernetes, ID: c.cluster, Label: c.session.label}
}

// Credential says which credential was used, never its value.
func (c *Collector) Credential() string { return c.session.credential }

// get sends one operation of the list. A token that the server no longer takes
// is renewed once.
func (c *Collector) get(ctx context.Context, name string, query url.Values) ([]byte, error) {
	o, ok := findOperation(name)
	if !ok {
		return nil, fmt.Errorf("%q is not on the list of operations", name)
	}
	address := *c.base
	address.Path = strings.TrimSuffix(c.base.Path, "/") + o.path()
	if c.base.RawPath != "" {
		address.RawPath = strings.TrimSuffix(c.base.RawPath, "/") + o.path()
	}
	address.RawQuery = query.Encode()
	for fresh := false; ; fresh = true {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("%s: the request could not be made", name)
		}
		r.Header.Set("Accept", o.accept())
		body, _, err := c.http.Do(ctx, name, r, func(r *http.Request) error {
			if c.session.token == nil {
				return nil
			}
			token, err := c.session.token(ctx, fresh)
			if err != nil {
				return err
			}
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		})
		var status *fetch.Error
		if !fresh && c.session.token != nil && errors.As(err, &status) && status.Status == http.StatusUnauthorized {
			continue
		}
		return body, err
	}
}

// listAll reads every page of a list. With an error it returns what was read
// before it, which is not the whole list.
func listAll[T any](ctx context.Context, c *Collector, name string) ([]T, error) {
	o, _ := findOperation(name)
	var (
		out      []T
		pages    fetch.Pages
		next     string
		limit    = pageSize
		restarts int
	)
	for {
		query := url.Values{}
		if limit > 0 {
			query.Set("limit", strconv.Itoa(limit))
		}
		if next != "" {
			query.Set("continue", next)
		}
		body, err := c.get(ctx, name, query)
		var status *fetch.Error
		if errors.As(err, &status) && status.Status == http.StatusGone && restarts < maxRestarts {
			// The page token ran out. The list is read again from the start, and
			// the last time in one piece.
			restarts++
			out, pages, next = nil, fetch.Pages{}, ""
			if restarts == maxRestarts {
				limit = 0
			}
			continue
		}
		if err != nil {
			return out, err
		}
		var page struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items json.RawMessage `json:"items"` // null for an empty list
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return out, fmt.Errorf("%s: the answer can not be read", name)
		}
		// Something in front of the server may answer 200 with anything.
		var items []T
		if !strings.HasSuffix(page.Kind, "List") || page.Items == nil || json.Unmarshal(page.Items, &items) != nil {
			return out, fmt.Errorf("%s: the answer is not a list", name)
		}
		// A server that ignores the Accept header would send the values.
		if o.metadata && (page.Kind != "PartialObjectMetadataList" || page.APIVersion != "meta.k8s.io/v1") {
			return nil, fmt.Errorf("%s: the server did not answer with metadata only, so the answer was not used", name)
		}
		out = append(out, items...)
		if len(out) > maxObjects {
			return out[:maxObjects], fmt.Errorf("%s: there are more than %d; the rest was not read", name, maxObjects)
		}
		if next = page.Metadata.Continue; next == "" {
			return out, nil
		}
		if err := pages.Next(next); err != nil {
			return out, fmt.Errorf("%s: %w", name, err)
		}
	}
}

// explain reads the Status object the API server answers a failure with.
func explain(status int, _ http.Header, body []byte) fetch.Problem {
	var s struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	}
	if json.NewDecoder(io.LimitReader(strings.NewReader(string(body)), 64<<10)).Decode(&s) != nil {
		return fetch.Problem{}
	}
	return fetch.Problem{Code: s.Reason, Message: s.Message}
}

// jsonString reads one string field of an object, or "".
func jsonString(body []byte, field string) string {
	var fields map[string]json.RawMessage
	var value string
	if json.Unmarshal(body, &fields) != nil || json.Unmarshal(fields[field], &value) != nil {
		return ""
	}
	return model.Short(value, 500)
}
