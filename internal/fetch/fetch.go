// Package fetch is the only way Kestrel talks to a cloud or cluster API. It sends
// the operations a provider has listed and nothing else, bounds what comes back,
// and keeps credentials out of errors.
package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxBody      = 64 << 20
	maxErrorBody = 64 << 10
	maxMessage   = 300
	maxWait      = 30 * time.Second
	defaultTries = 4
)

// Gate decides whether an operation may be sent. It sees the request before it is
// signed.
type Gate func(op string, r *http.Request) error

// Kind sorts failures by what they mean for a scan.
type Kind int

const (
	Other     Kind = iota
	Denied         // the credential has no right to do this
	Missing        // there is no such thing, which is often the answer
	Off            // the service is not turned on
	Throttled      // asked too often; it is tried again
)

// Problem is what a provider's error body says. A zero Kind is filled in from the
// HTTP status.
type Problem struct {
	Code    string
	Message string
	Kind    Kind
}

// Error is an answer that is not a success. It never holds a header, a query or a
// request body.
type Error struct {
	Op     string
	Status int
	Problem
}

func (e *Error) Error() string {
	text := fmt.Sprintf("%s: HTTP %d", e.Op, e.Status)
	if e.Code != "" {
		text += " " + e.Code
	}
	if e.Message != "" {
		text += ": " + e.Message
	}
	return text
}

// KindOf returns the kind of a failed request, and Other for any other error.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return Other
}

// CodeOf returns the provider's error code, or "".
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type Options struct {
	Gate Gate // required
	// Explain reads the provider's error body.
	Explain func(status int, header http.Header, body []byte) Problem
	TLS     *tls.Config // for a cluster with its own authority; nil for the system's
	// Loopback allows plain HTTP to this machine, for emulators and for container
	// credential endpoints.
	Loopback bool
	Timeout  time.Duration // one try; 60 seconds when zero
	Tries    int           // 4 when zero
}

type Client struct {
	o    Options
	http *http.Client
	wait func(ctx context.Context, d time.Duration) error
}

func New(o Options) *Client {
	if o.Timeout == 0 {
		o.Timeout = time.Minute
	}
	if o.Tries == 0 {
		o.Tries = defaultTries
	}
	t := &http.Transport{
		// Metadata and loopback answers hold credentials, so they do not go through a proxy.
		Proxy: func(r *http.Request) (*url.URL, error) {
			if r.URL.Scheme != "https" {
				return nil, nil
			}
			return http.ProxyFromEnvironment(r)
		},
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     time.Minute,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if o.TLS != nil {
		t.TLSClientConfig = o.TLS.Clone()
	}
	return &Client{
		o: o,
		http: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		wait: sleep,
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Do sends one operation and returns the body of a 2xx answer. It signs every try
// anew. The headers of the answer are returned with an *Error as well.
func (c *Client) Do(ctx context.Context, op string, r *http.Request, sign func(*http.Request) error) ([]byte, http.Header, error) {
	if c.o.Gate == nil {
		return nil, nil, fmt.Errorf("%s: there is no list of allowed operations", op)
	}
	if err := c.o.Gate(op, r); err != nil {
		return nil, nil, fmt.Errorf("%s was not sent: %w", op, err)
	}
	if err := c.checkURL(r.URL); err != nil {
		return nil, nil, fmt.Errorf("%s was not sent: %w", op, err)
	}
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(io.LimitReader(r.Body, maxBody)); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", op, err)
		}
		r.Body.Close()
	}
	for try := 1; ; try++ {
		data, header, after, err := c.try(ctx, op, r, body, sign)
		if err == nil || try >= c.o.Tries || after < 0 {
			return data, header, err
		}
		// The wait grows with every try, and differs between clients that failed together.
		step := time.Second << (try - 1)
		if e := c.wait(ctx, max(after, step/2+rand.N(step))); e != nil {
			return nil, header, err
		}
	}
}

// try sends the request once. after is how long the server asks to wait, and is
// negative when trying again would not help.
func (c *Client) try(ctx context.Context, op string, r *http.Request, body []byte, sign func(*http.Request) error) ([]byte, http.Header, time.Duration, error) {
	const stop = -1
	ctx, cancel := context.WithTimeout(ctx, c.o.Timeout)
	defer cancel()
	q := r.Clone(ctx)
	if body != nil {
		q.Body = io.NopCloser(bytes.NewReader(body))
		q.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		q.ContentLength = int64(len(body))
	}
	if q.Header.Get("User-Agent") == "" {
		q.Header.Set("User-Agent", "kestrel")
	}
	if sign != nil {
		if err := sign(q); err != nil {
			return nil, nil, stop, fmt.Errorf("%s was not sent: %w", op, err)
		}
	}
	res, err := c.http.Do(q)
	if err != nil {
		return nil, nil, retryNetwork(err), fmt.Errorf("%s: %s: %w", op, q.URL.Host, bare(err))
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 2 {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		if err != nil {
			return nil, res.Header, 0, fmt.Errorf("%s: %s: reading the answer: %w", op, q.URL.Host, bare(err))
		}
		if len(data) > maxBody {
			return nil, res.Header, stop, fmt.Errorf("%s: the answer is larger than %d MiB", op, maxBody>>20)
		}
		return data, res.Header, 0, nil
	}
	data, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorBody))
	e := &Error{Op: op, Status: res.StatusCode}
	if c.o.Explain != nil {
		e.Problem = c.o.Explain(res.StatusCode, res.Header, data)
	}
	e.Code = clean(e.Code, 100)
	e.Message = clean(redact(e.Message, q, body), maxMessage)
	if e.Kind == Other {
		e.Kind = kindOfStatus(res.StatusCode)
	}
	if e.Kind == Throttled || res.StatusCode >= 500 && res.StatusCode != http.StatusNotImplemented {
		return nil, res.Header, retryAfter(res.Header), e
	}
	return nil, res.Header, stop, e
}

func kindOfStatus(status int) Kind {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return Denied
	case http.StatusNotFound:
		return Missing
	case http.StatusTooManyRequests:
		return Throttled
	}
	return Other
}

// bare takes the URL out of an error: its query may hold a token.
func bare(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

func retryNetwork(err error) time.Duration {
	var authority x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.Is(err, context.Canceled) || errors.As(err, &authority) || errors.As(err, &name) || errors.As(err, &invalid) {
		return -1
	}
	return 0
}

// retryAfter reads how long the server asks to wait. A longer wait than the limit
// is cut to it.
func retryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	var d time.Duration
	if n, err := strconv.Atoi(v); err == nil {
		d = time.Duration(min(max(n, 0), 3600)) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = max(time.Until(t), 0)
	}
	return min(d, maxWait)
}

// redact takes what the request carried out of a provider's message. Some echo
// the signed headers when a signature does not match.
func redact(message string, r *http.Request, body []byte) string {
	const short = 16 // shorter values are regions, versions and the like
	hide := func(v string) {
		if len(v) >= short {
			message = strings.ReplaceAll(message, v, "[hidden]")
		}
	}
	for name, values := range r.Header {
		switch strings.ToLower(name) {
		case "content-type", "accept", "user-agent", "x-amz-target":
			continue
		}
		for _, v := range values {
			hide(v)
			for _, part := range strings.Fields(v) {
				hide(part)
			}
		}
	}
	forms := []url.Values{r.URL.Query()}
	if form, err := url.ParseQuery(string(body)); err == nil && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		forms = append(forms, form)
	}
	for _, form := range forms {
		for name, values := range form {
			lower := strings.ToLower(name)
			if !slices.ContainsFunc([]string{"token", "secret", "assertion", "password", "signature", "credential"},
				func(s string) bool { return strings.Contains(lower, s) }) {
				continue
			}
			for _, v := range values {
				hide(v)
			}
		}
	}
	return message
}

// clean makes provider text one printable line of at most limit characters.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

// metadata hosts give a machine its own credentials, over plain HTTP.
var metadata = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("169.254.170.2"),
	netip.MustParseAddr("169.254.170.23"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("fd00:ec2::23"),
}

func (c *Client) checkURL(u *url.URL) error {
	switch {
	case u.Host == "":
		return errors.New("the address has no host")
	case u.User != nil:
		return errors.New("the address holds a user name")
	case u.Scheme == "https":
		return nil
	case u.Scheme != "http":
		return fmt.Errorf("the scheme %q is not https", u.Scheme)
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	switch {
	case host == "metadata.google.internal", err == nil && slices.Contains(metadata, addr):
		if p := u.Port(); p == "" || p == "80" {
			return nil
		}
	case c.o.Loopback && (host == "localhost" || err == nil && addr.IsLoopback()):
		return nil
	}
	return fmt.Errorf("%s is not reached over https", u.Host)
}

// SameHost reads the link to the next page of an answer that came from base. A
// link to another host is refused, because the request would carry the credential
// there. The port that the scheme uses anyway is left out of the link, so that it
// names the host as the first request did.
func SameHost(base *url.URL, link string) (*url.URL, error) {
	u, err := base.Parse(link)
	if err != nil {
		return nil, errors.New("the link to the next page can not be read")
	}
	if u.Scheme != base.Scheme || !strings.EqualFold(withoutDefaultPort(u), withoutDefaultPort(base)) || u.User != nil {
		return nil, fmt.Errorf("the link to the next page leads to another host, %.100q", u.Host)
	}
	u.Host = withoutDefaultPort(u)
	return u, nil
}

// withoutDefaultPort is the host of an address, with its port only when that is
// not the one of the scheme.
func withoutDefaultPort(u *url.URL) string {
	switch {
	case u.Scheme == "https" && u.Port() == "443":
		return strings.TrimSuffix(u.Host, ":443")
	case u.Scheme == "http" && u.Port() == "80":
		return strings.TrimSuffix(u.Host, ":80")
	}
	return u.Host
}
