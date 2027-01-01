package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	webhookTimeout = 10 * time.Second
	// Message size limits of the chat services, in characters.
	slackLimit   = 30000
	discordLimit = 2000
)

type webhookKind int

const (
	kindJSON webhookKind = iota
	kindSlack
	kindDiscord
)

// Webhook posts findings and alerts to a URL. The URL usually holds a token, so
// only its host ever appears in an error.
type Webhook struct {
	Warnings []string
	// Complete must be set when everything could be judged.
	Complete bool

	url    string
	host   string
	kind   webhookKind
	client *http.Client
}

// NewWebhook accepts an https URL, or an http URL to this machine.
func NewWebhook(raw string) (*Webhook, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// The parser's error quotes the URL.
		return nil, errors.New("webhook: the URL cannot be read")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("webhook: the URL has no host")
	}
	host := strings.ToLower(u.Hostname())
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("webhook %s: use https; http is only allowed to this machine", clean(u.Host, maxName))
		}
	default:
		return nil, errors.New("webhook: the URL must start with https://")
	}
	w := &Webhook{
		url:  u.String(),
		host: clean(u.Host, maxName),
		client: &http.Client{
			Timeout: webhookTimeout,
			// The 3xx answer is returned as it is and reported as a failure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	switch {
	case host == "hooks.slack.com" || host == "hooks.slack-gov.com":
		w.kind = kindSlack
	case (host == "discord.com" || host == "discordapp.com" || host == "ptb.discord.com" || host == "canary.discord.com") &&
		strings.HasPrefix(u.Path, "/api/webhooks/"):
		w.kind = kindDiscord
	}
	return w, nil
}

// SendFindings posts the findings, even when there are none.
func (w *Webhook) SendFindings(ctx context.Context, findings []model.Finding) error {
	if w.kind == kindJSON {
		d := newFindingsDocument(findings, w.Warnings, w.Complete)
		d.Kind = "findings"
		return w.post(ctx, d)
	}
	head := "Kestrel: " + summary(findings)
	if !w.Complete {
		head += ", scan INCOMPLETE"
	}
	lines := []string{head}
	for _, f := range findings {
		mark := ""
		switch {
		case f.Accepted != "":
			mark = " (accepted)"
		case f.Conditional:
			mark = " (conditional)"
		}
		lines = append(lines, fmt.Sprintf("%s %s %s%s: %s", clean(f.Severity, 16), clean(f.RuleID, 32),
			clean(f.Title, maxTitle), mark, clean(f.Description, maxText)))
	}
	// Last, because what does not fit is cut from the end.
	for _, warning := range w.Warnings {
		lines = append(lines, "warning: "+clean(warning, maxText))
	}
	return w.postText(ctx, lines)
}

func (w *Webhook) SendAlert(ctx context.Context, a model.EnrichedAlert) error {
	if w.kind == kindJSON {
		return w.post(ctx, alertDocument{Kind: "alert", SchemaVersion: 1, Alert: a})
	}
	lines := []string{fmt.Sprintf("Kestrel: %s %s %s", clean(a.Severity, 16), clean(a.RuleID, 32), clean(a.Message, maxText))}
	if a.Activity != nil {
		lines = append(lines, "time: "+a.Activity.Time.UTC().Format(time.RFC3339))
		lines = append(lines, activityLines(a)...)
	} else {
		name := a.Event.ContainerName
		if name == "" {
			name = model.ShortID(a.Event.ContainerID)
		}
		if name == "" {
			name = "host"
		}
		lines = append(lines, fmt.Sprintf("container: %s  %s", clean(name, maxName), about(a.Event)))
	}
	if a.Action != "" {
		lines = append(lines, "kestrel: "+clean(a.Action, maxName))
	}
	return w.postText(ctx, append(lines, "blast radius: "+radius(a.BlastRadius)))
}

var (
	// Slack reads <...> as mentions and links.
	slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	// Discord reads Markdown, including links with a label of the writer's choice.
	discordEscape = strings.NewReplacer(`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `~`, `\~`,
		`|`, `\|`, `[`, `\[`, `]`, `\]`, `<`, `\<`, `>`, `\>`, `#`, `\#`)
)

func (w *Webhook) postText(ctx context.Context, lines []string) error {
	escape, limit := slackEscape, slackLimit
	if w.kind == kindDiscord {
		escape, limit = discordEscape, discordLimit
	}
	text := joinWithin(lines, escape, limit)
	if w.kind == kindDiscord {
		return w.post(ctx, map[string]any{
			"content":          text,
			"allowed_mentions": map[string]any{"parse": []string{}},
		})
	}
	return w.post(ctx, map[string]any{
		"text":         text,
		"mrkdwn":       false,
		"link_names":   false,
		"unfurl_links": false,
		"unfurl_media": false,
	})
}

// joinWithin escapes and joins the lines, saying how many did not fit.
func joinWithin(lines []string, escape *strings.Replacer, limit int) string {
	const room = 64 // for the line that says what was left out
	var b strings.Builder
	n := 0
	for i, line := range lines {
		line = escape.Replace(line)
		size := utf8.RuneCountInString(line) + 1
		if n+size > limit-room {
			fmt.Fprintf(&b, "(%d more lines not shown)", len(lines)-i)
			return b.String()
		}
		b.WriteString(line)
		b.WriteByte('\n')
		n += size
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func (w *Webhook) post(ctx context.Context, payload any) error {
	data, err := encode(payload, false)
	if err != nil {
		return fmt.Errorf("webhook %s: the message could not be encoded", w.host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("webhook %s: the request could not be built", w.host)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kestrel")
	res, err := w.client.Do(req)
	if err != nil {
		return w.failure(ctx, err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return fmt.Errorf("webhook %s: redirect refused (status %d)", w.host, res.StatusCode)
	}
	return fmt.Errorf("webhook %s: status %d", w.host, res.StatusCode)
}

// failure describes a request error without copying its text: the HTTP
// client's errors quote the whole URL.
func (w *Webhook) failure(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("webhook %s: %w", w.host, ctxErr)
	}
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	var opErr *net.OpError
	reason := "request failed"
	switch {
	case errors.As(err, &netErr) && netErr.Timeout():
		reason = "timed out"
	case errors.As(err, &certErr):
		reason = "the server's certificate is not trusted"
	case errors.As(err, &dnsErr):
		reason = "the host name could not be resolved"
	case errors.As(err, &opErr):
		reason = "connection failed (" + clean(opErr.Op, 16) + ")"
	}
	return fmt.Errorf("webhook %s: %s", w.host, reason)
}
