package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
)

const atOnce = 12 // requests in flight

type partition struct {
	name      string
	suffix    string
	iamHost   string
	iamRegion string // signs IAM, and records the events of global services
	home      string // used when no region is named
}

var partitions = map[string]partition{
	"aws":        {"aws", "amazonaws.com", "iam.amazonaws.com", "us-east-1", "us-east-1"},
	"aws-cn":     {"aws-cn", "amazonaws.com.cn", "iam.cn-north-1.amazonaws.com.cn", "cn-north-1", "cn-north-1"},
	"aws-us-gov": {"aws-us-gov", "amazonaws.com", "iam.us-gov.amazonaws.com", "us-gov-west-1", "us-gov-west-1"},
}

func partitionOf(region string) partition {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return partitions["aws-cn"]
	case strings.HasPrefix(region, "us-gov-"):
		return partitions["aws-us-gov"]
	}
	return partitions["aws"]
}

// sender is what carries a request out; a *fetch.Client.
type sender interface {
	Do(ctx context.Context, op string, r *http.Request, sign func(*http.Request) error) ([]byte, http.Header, error)
}

// client sends the operations of the table, signed.
type client struct {
	gate     gate
	api      sender
	metadata *fetch.Client // short waits: most machines have no such service
	part     partition
	creds    *credentialCache
	now      func() time.Time
	slots    chan struct{}
}

// newClient makes the two HTTP clients. endpoint, when set, receives every
// request; it has to be on this machine, because requests carry credentials.
func newClient(endpoint string) (*client, error) {
	c := &client{now: time.Now, slots: make(chan struct{}, atOnce), part: partitions["aws"]}
	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || !loopbackHost(u.Hostname()) {
			return nil, errors.New("aws: the endpoint has to be an http or https address on this machine")
		}
		c.gate.endpoint = &url.URL{Scheme: u.Scheme, Host: u.Host}
	}
	c.build(false)
	return c, nil
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func (c *client) build(loopback bool) {
	loopback = loopback || c.gate.endpoint != nil
	o := fetch.Options{Gate: c.gate.check, Explain: explain, Loopback: loopback}
	c.api = fetch.New(o)
	o.Timeout, o.Tries = 2*time.Second, 2
	c.metadata = fetch.New(o)
}

// request is one operation with what it is asked about.
type request struct {
	op      string
	region  string
	account string     // s3control
	form    url.Values // query and ec2
	body    any        // json
	args    []string   // the {} and {+} of a rest path
	query   url.Values // rest
	header  http.Header
}

func (c *client) host(svc service, region, account string) string {
	if svc.host == "{iam}" {
		return c.part.iamHost
	}
	return strings.NewReplacer("{region}", region, "{suffix}", c.part.suffix, "{account}", account).Replace(svc.host)
}

// build makes the HTTP request of an operation, without a signature.
func (c *client) request(ctx context.Context, q request) (*http.Request, error) {
	o, ok := operations[q.op]
	if !ok {
		return nil, fmt.Errorf("%s is not on the list of reads", q.op)
	}
	svc := o.service()
	path, args := "", q.args
	for i, segment := range strings.Split(o.path, "/") {
		if i > 0 {
			path += "/"
		}
		switch segment {
		case "{}", "{+}":
			if len(args) == 0 {
				return nil, fmt.Errorf("%s: a part of the path is missing", q.op)
			}
			path += escape(args[0], segment == "{+}")
			args = args[1:]
		default:
			path += segment
		}
	}
	var body io.Reader
	header := http.Header{}
	switch svc.protocol {
	case protoQuery, protoEC2:
		form := url.Values{}
		for k, v := range q.form {
			form[k] = v
		}
		form.Set("Action", o.action())
		form.Set("Version", svc.version)
		body = strings.NewReader(form.Encode())
		header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	case protoJSON:
		in := q.body
		if in == nil {
			in = struct{}{}
		}
		data, err := json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", q.op, err)
		}
		body = strings.NewReader(string(data))
		header.Set("Content-Type", "application/x-amz-json-"+svc.jsonType)
		header.Set("X-Amz-Target", svc.target+"."+o.action())
	case protoRESTJSON:
		if q.body != nil {
			data, err := json.Marshal(q.body)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", q.op, err)
			}
			body = strings.NewReader(string(data))
			header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range q.header {
		header[k] = v
	}
	host := c.host(svc, q.region, q.account)
	r, err := http.NewRequestWithContext(ctx, o.method, "https://"+host+"/", body)
	if err != nil {
		return nil, fmt.Errorf("%s: the address can not be built", q.op)
	}
	r.URL.RawPath = path
	if r.URL.Path, err = url.PathUnescape(path); err != nil {
		return nil, fmt.Errorf("%s: the path can not be built", q.op)
	}
	query := url.Values{}
	for k, v := range q.query {
		query[k] = v
	}
	if o.sub != "" && !query.Has(o.sub) {
		if o.sub == "list-type" {
			query.Set(o.sub, "2")
		} else {
			query.Set(o.sub, "")
		}
	}
	// Spaces are sent as %20, which is what is signed.
	r.URL.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	r.Header = header
	c.direct(r)
	return r, nil
}

// direct sends the request to the test endpoint when one is set. The Host header
// keeps the name of the service.
func (c *client) direct(r *http.Request) {
	if e := c.gate.endpoint; e != nil {
		r.Host = r.URL.Host
		r.URL.Scheme, r.URL.Host = e.Scheme, e.Host
	}
}

// send signs and sends one operation and returns the answer. A nil cache of
// credentials leaves it unsigned.
func (c *client) send(ctx context.Context, q request, creds *credentialCache) ([]byte, http.Header, error) {
	r, err := c.request(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	o := operations[q.op]
	signing := o.service().signing
	region := q.region
	if o.service().host == "{iam}" {
		region = c.part.iamRegion
	}
	var sign func(*http.Request) error
	if creds != nil {
		k, err := creds.get(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", q.op, err)
		}
		sign = func(r *http.Request) error { return signRequest(r, k, region, signing, c.now()) }
	}
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	defer func() { <-c.slots }()
	return c.api.Do(ctx, q.op, r, sign)
}

func (c *client) do(ctx context.Context, q request) ([]byte, http.Header, error) {
	return c.send(ctx, q, c.creds)
}

// errUnreadable stands for every parse error: the text of one can quote the
// answer, and answers hold variables of functions and credentials.
var errUnreadable = errors.New("the answer could not be read")

func (c *client) xml(ctx context.Context, q request, out any) error {
	data, _, err := c.do(ctx, q)
	if err != nil {
		return err
	}
	if err := unmarshalXML(data, out); err != nil {
		return fmt.Errorf("%s: %w", q.op, err)
	}
	return nil
}

func unmarshalXML(data []byte, out any) error {
	if xml.Unmarshal(data, out) != nil {
		return errUnreadable
	}
	return nil
}

func (c *client) json(ctx context.Context, q request, out any) error {
	data, _, err := c.do(ctx, q)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, out) != nil {
		return fmt.Errorf("%s: %w", q.op, errUnreadable)
	}
	return nil
}

var codes = map[string]fetch.Kind{
	"AccessDenied": fetch.Denied, "AccessDeniedException": fetch.Denied, "UnauthorizedOperation": fetch.Denied,
	"AuthorizationError": fetch.Denied, "AuthorizationErrorException": fetch.Denied, "AccessDeniedError": fetch.Denied,
	"KMSAccessDeniedException": fetch.Denied, "KMS.AccessDeniedException": fetch.Denied,
	"OptInRequired": fetch.Off, "SubscriptionRequiredException": fetch.Off,
	"Throttling": fetch.Throttled, "ThrottlingException": fetch.Throttled, "RequestLimitExceeded": fetch.Throttled,
	"SlowDown": fetch.Throttled, "TooManyRequestsException": fetch.Throttled, "Throttled": fetch.Throttled,
	"RequestThrottled": fetch.Throttled, "RequestThrottledException": fetch.Throttled,
	"NoSuchEntity": fetch.Missing, "ResourceNotFoundException": fetch.Missing,
}

// explain reads the error body of any of the AWS protocols.
func explain(_ int, header http.Header, body []byte) fetch.Problem {
	var p fetch.Problem
	if text := strings.TrimSpace(string(body)); strings.HasPrefix(text, "<") {
		var x struct {
			Code    string `xml:"Code"` // S3
			Message string `xml:"Message"`
			Error   struct {
				Code    string
				Message string
			} `xml:"Error"` // query, and S3 Control
			Errors struct {
				Error struct {
					Code    string
					Message string
				}
			} `xml:"Errors"` // ec2
		}
		if xml.Unmarshal(body, &x) == nil {
			p.Code = firstOf(x.Code, x.Error.Code, x.Errors.Error.Code)
			p.Message = firstOf(x.Message, x.Error.Message, x.Errors.Error.Message)
		}
	} else {
		var j struct {
			Type    string `json:"__type"`
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &j) == nil {
			p.Code, p.Message = firstOf(j.Type, j.Code), j.Message
		}
	}
	if h := header.Get("X-Amzn-Errortype"); h != "" {
		p.Code = h
	}
	p.Code, _, _ = strings.Cut(p.Code, ":")
	if _, after, found := strings.Cut(p.Code, "#"); found {
		p.Code = after
	}
	p.Kind = codes[p.Code]
	return p
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// absent reports an error that says a service is not offered in a region: the
// address of such an endpoint does not exist.
func absent(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// pages calls one for every page of a list. It stops at a repeated page and at
// the most pages one list may have.
func pages(ctx context.Context, one func(token string) (next string, err error)) error {
	var seen fetch.Pages
	token := ""
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := one(token)
		if err != nil || next == "" {
			return err
		}
		if err := seen.Next(next); err != nil {
			return err
		}
		token = next
	}
}

// gather does f for every item, a few at a time, and returns the answers in the
// order of the items, so that they can be put in the graph from one goroutine.
func gather[T, R any](ctx context.Context, items []T, f func(context.Context, T) R) []R {
	out := make([]R, len(items))
	index := make([]int, len(items))
	for i := range index {
		index[i] = i
	}
	var mu sync.Mutex
	fetch.Each(ctx, atOnce, index, func(ctx context.Context, i int) {
		r := f(ctx, items[i])
		mu.Lock()
		out[i] = r
		mu.Unlock()
	})
	return out
}
