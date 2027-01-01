package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	pushTimeout  = 5 * time.Minute
	alertsInPush = 500
	bytesInPush  = 4 << 20 // of alerts
	maxAnswer    = 4 << 10
)

// Client pushes to a hub. An error from it names the hub's host and never the
// rest of its address or the token.
type Client struct {
	base  string
	host  string
	token string
	http  *http.Client
}

// NewClient takes the address of a hub and a token of it. The address must use
// HTTPS unless it is this machine.
func NewClient(address, token string) (*Client, error) {
	u, err := url.Parse(address)
	// The address is not quoted: it may hold a password.
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("hub: the address has the form https://host[:port], with no user, query or fragment")
	}
	host := sanitize.Text(u.Host, 200)
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("hub: %s: the address must use https; plain http is only for this machine", host)
	}
	if len(token) != tokenLength || !strings.HasPrefix(token, tokenPrefix) || strings.ContainsAny(token, " \r\n\t") {
		return nil, fmt.Errorf("hub: %s: that is not a hub token; it starts with %s", host, tokenPrefix)
	}
	return &Client{
		base: u.Scheme + "://" + u.Host + strings.TrimSuffix(u.EscapedPath(), "/"), host: host, token: token,
		http: &http.Client{
			Timeout: pushTimeout,
			// A redirect could take the token and the scan somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// PushScan sends one scan. The hub evaluates it. What is over a limit of the hub
// for one value is cut to fit, with a warning in what is sent; a scan that is
// over a limit as a whole is sent as it is and refused there, so that the hub
// knows it did not arrive.
func (c *Client) PushScan(ctx context.Context, scan *model.Scan) error {
	return c.push(ctx, "/api/ingest/scan", fit(scan))
}

// PushAlerts sends alerts, several requests when there are many.
func (c *Client) PushAlerts(ctx context.Context, alerts []model.EnrichedAlert) error {
	var chunk []model.EnrichedAlert
	size := 0
	send := func() error {
		if len(chunk) == 0 {
			return nil
		}
		err := c.push(ctx, "/api/ingest/alerts", map[string]any{"alerts": chunk})
		chunk, size = nil, 0
		return err
	}
	for _, a := range alerts {
		a, n := fitAlert(a)
		if len(chunk) == alertsInPush || size+n > bytesInPush {
			if err := send(); err != nil {
				return err
			}
		}
		chunk, size = append(chunk, a), size+n
	}
	return send()
}

func (c *Client) push(ctx context.Context, path string, v any) error {
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	if err := json.NewEncoder(z).Encode(v); err != nil {
		return fmt.Errorf("hub: %s: %w", c.host, err)
	}
	if err := z.Close(); err != nil {
		return fmt.Errorf("hub: %s: %w", c.host, err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, &body)
	if err != nil {
		return fmt.Errorf("hub: %s: the request could not be made", c.host)
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	res, err := c.http.Do(r)
	if err != nil {
		// A url.Error quotes the whole address.
		var full *url.Error
		if errors.As(err, &full) {
			err = full.Err
		}
		return fmt.Errorf("hub: %s: %s", c.host, c.clean(err.Error()))
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	switch {
	case res.StatusCode/100 == 2:
		return nil
	case res.StatusCode/100 == 3:
		return fmt.Errorf("hub: %s: answered with a redirect, which is not followed", c.host)
	}
	message := c.clean(strings.TrimSpace(string(answer)))
	return fmt.Errorf("hub: %s: refused the push: %d %s: %s", c.host, res.StatusCode, http.StatusText(res.StatusCode), message)
}

// clean takes the token and the address out of a text that came from outside.
func (c *Client) clean(s string) string {
	s = strings.ReplaceAll(s, c.token, "[token]")
	s = strings.ReplaceAll(s, c.base, c.host)
	return sanitize.Text(s, 300)
}
