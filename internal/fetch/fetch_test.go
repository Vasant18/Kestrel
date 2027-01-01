package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
)

const secret = "FwoGZXIvYXdzEBYaDExampleSessionToken"

// net/http reads the proxy once for a process, so it is set before any test.
func TestMain(m *testing.M) {
	os.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	os.Exit(m.Run())
}

func open(string, *http.Request) error { return nil }

// client talks to a server on this machine and records its waits.
func client(o Options) (*Client, *[]time.Duration) {
	o.Loopback = true
	if o.Gate == nil {
		o.Gate = open
	}
	c := New(o)
	var waits []time.Duration
	c.wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return c, &waits
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, address string) *http.Request {
	t.Helper()
	r, err := http.NewRequest("GET", address, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func sign(r *http.Request) error { r.Header.Set("Authorization", "Bearer "+secret); return nil }

func TestARefusedOperationIsNeitherSignedNorSent(t *testing.T) {
	var sent atomic.Int32
	s := serve(t, func(http.ResponseWriter, *http.Request) { sent.Add(1) })
	c, _ := client(Options{Gate: func(op string, r *http.Request) error {
		if op != "s3:ListBuckets" {
			return errors.New("not on the list")
		}
		return nil
	}})
	signed := false
	_, _, err := c.Do(t.Context(), "s3:DeleteBucket", get(t, s.URL), func(*http.Request) error { signed = true; return nil })
	if err == nil || signed || sent.Load() != 0 {
		t.Errorf("error %v, signed %v, sent %d", err, signed, sent.Load())
	}
	if _, _, err := c.Do(t.Context(), "s3:ListBuckets", get(t, s.URL), nil); err != nil {
		t.Error(err)
	}
	if _, _, err := New(Options{Loopback: true}).Do(t.Context(), "x", get(t, s.URL), nil); err == nil {
		t.Error("a client without a list sent something")
	}
}

func TestAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"https://ec2.eu-west-1.amazonaws.com/":     true,
		"http://ec2.eu-west-1.amazonaws.com/":      false,
		"http://169.254.169.254/latest/api/token":  true,
		"http://169.254.169.254:8080/":             false,
		"http://169.254.169.253/":                  false,
		"http://[fd00:ec2::23]/v1/credentials":     true,
		"http://metadata.google.internal/x":        true,
		"http://metadata.google.internal.evil.io/": false,
		"http://127.0.0.1:4566/":                   false,
		"http://localhost/":                        false,
		"https://user:pw@example.com/":             false,
		"file:///etc/passwd":                       false,
		"/relative":                                false,
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if got := New(Options{}).checkURL(u) == nil; got != want {
			t.Errorf("%s allowed = %v", address, got)
		}
	}
	u, _ := url.Parse("http://127.0.0.1:4566/")
	if New(Options{Loopback: true}).checkURL(u) != nil {
		t.Error("a test endpoint on this machine was refused")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var stolen atomic.Bool
	other := serve(t, func(http.ResponseWriter, *http.Request) { stolen.Store(true) })
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	c, _ := client(Options{})
	_, _, err := c.Do(t.Context(), "op", get(t, s.URL), sign)
	if err == nil || stolen.Load() {
		t.Errorf("error %v, followed %v", err, stolen.Load())
	}
}

func TestTriesAgain(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		kind   Kind
		tries  int32
	}{
		"too many requests": {429, Other, 4},
		"server error":      {503, Other, 4},
		"throttled as 400":  {400, Throttled, 4},
		"denied":            {403, Other, 1},
		"bad request":       {400, Other, 1},
		"not implemented":   {501, Other, 1},
	} {
		var tries atomic.Int32
		s := serve(t, func(w http.ResponseWriter, r *http.Request) {
			tries.Add(1)
			if b, _ := io.ReadAll(r.Body); string(b) != "Action=List" {
				t.Errorf("%s: body on try %d is %q", name, tries.Load(), b)
			}
			w.WriteHeader(tt.status)
		})
		c, waits := client(Options{Explain: func(int, http.Header, []byte) Problem { return Problem{Kind: tt.kind} }})
		r, _ := http.NewRequest("POST", s.URL, strings.NewReader("Action=List"))
		signed := 0
		_, _, err := c.Do(t.Context(), "op", r, func(*http.Request) error { signed++; return nil })
		if err == nil || tries.Load() != tt.tries || signed != int(tt.tries) {
			t.Errorf("%s: %d tries, signed %d times, error %v", name, tries.Load(), signed, err)
		}
		for i, d := range *waits {
			if step := time.Second << i; d < step/2 || d >= step*3/2 {
				t.Errorf("%s: wait %d is %s", name, i, d)
			}
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"": 0, "5": 5 * time.Second, "-5": 0, "99999999": maxWait, "soon": 0,
		time.Now().Add(time.Hour).UTC().Format(http.TimeFormat): maxWait,
	} {
		if got := retryAfter(http.Header{"Retry-After": {value}}); got != want {
			t.Errorf("Retry-After %q = %s, want %s", value, got, want)
		}
	}
}

func TestErrorsHoldNoCredential(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		// What a service says when a signature does not match.
		json.NewEncoder(w).Encode(map[string]string{"message": "The canonical string was\nx-amz-security-token:" +
			r.Header.Get("X-Amz-Security-Token") + "\n" + r.Header.Get("Authorization") + " " + form.Get("client_secret") +
			" " + r.URL.Query().Get("access_token") + strings.Repeat(" more", 200)})
	})
	c, _ := client(Options{Explain: func(_ int, _ http.Header, body []byte) Problem {
		var m struct{ Message string }
		json.Unmarshal(body, &m)
		return Problem{Code: "SignatureDoesNotMatch", Message: m.Message}
	}})
	r, _ := http.NewRequest("POST", s.URL+"/?access_token="+secret, strings.NewReader("client_secret="+secret))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, _, err := c.Do(t.Context(), "sts:GetCallerIdentity", r, func(r *http.Request) error {
		r.Header.Set("X-Amz-Security-Token", secret)
		return sign(r)
	})
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("error = %v", err)
	}
	if KindOf(err) != Denied || CodeOf(err) != "SignatureDoesNotMatch" || len([]rune(err.Error())) > maxMessage+100 {
		t.Errorf("kind %d, code %q, %d characters", KindOf(err), CodeOf(err), len(err.Error()))
	}

	// A failed connection names the host and not the query.
	s.Close()
	_, _, err = c.Do(t.Context(), "op", get(t, s.URL+"/?access_token="+secret), sign)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("error = %v", err)
	}
}

func TestALargeAnswerIsRefused(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 1<<20)
		for range 65 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	c, waits := client(Options{})
	if _, _, err := c.Do(t.Context(), "op", get(t, s.URL), nil); err == nil || !strings.Contains(err.Error(), "larger than 64 MiB") || len(*waits) != 0 {
		t.Errorf("error %v after %d waits", err, len(*waits))
	}
}

func TestASlowAnswerEnds(t *testing.T) {
	done := make(chan struct{})
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-done:
		case <-r.Context().Done():
		}
	})
	defer close(done)
	c, _ := client(Options{Timeout: 50 * time.Millisecond, Tries: 2})
	if _, _, err := c.Do(t.Context(), "op", get(t, s.URL), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v", err)
	}
}

func TestAnUntrustedCertificateIsRefused(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the request arrived") }))
	defer s.Close()
	s.Config.ErrorLog = nil
	c, waits := client(Options{})
	if _, _, err := c.Do(t.Context(), "op", get(t, s.URL), sign); err == nil || len(*waits) != 0 {
		t.Errorf("error %v after %d waits", err, len(*waits))
	}
}

func TestMetadataDoesNotGoThroughAProxy(t *testing.T) {
	proxy := New(Options{}).http.Transport.(*http.Transport).Proxy
	if u, err := proxy(get(t, "http://169.254.169.254/latest/api/token")); u != nil || err != nil {
		t.Errorf("proxy = %v, %v", u, err)
	}
}

func TestSameHost(t *testing.T) {
	base, _ := url.Parse("https://management.azure.com/subscriptions?api-version=1")
	for link, want := range map[string]bool{
		"https://management.azure.com/subscriptions?$skiptoken=x": true,
		"https://MANAGEMENT.azure.com/x":                          true,
		"/subscriptions?page=2":                                   true,
		"https://evil.example/x":                                  false,
		"//evil.example/x":                                        false,
		"http://management.azure.com/x":                           false,
		"https://management.azure.com:8443/x":                     false,
		"https://a@management.azure.com/x":                        false,
		":":                                                       false,
		// The port that the scheme uses anyway names the same host.
		"https://management.azure.com:443/x": true,
		"https://management.azure.com:80/x":  false,
		"https://evil.example:443/x":         false,
	} {
		if _, err := SameHost(base, link); (err == nil) != want {
			t.Errorf("%s: %v", link, err)
		}
	}
	// The link that is followed names the host as the first page did.
	for _, tt := range [][3]string{
		{"https://a.example/x", "https://a.example:443/y", "a.example"},
		{"https://a.example:443/x", "https://a.example/y", "a.example"},
		{"http://127.0.0.1:80/x", "http://127.0.0.1/y", "127.0.0.1"},
		{"https://[2001:db8::1]/x", "https://[2001:db8::1]:443/y", "[2001:db8::1]"},
	} {
		base, _ := url.Parse(tt[0])
		if u, err := SameHost(base, tt[1]); err != nil || u.Host != tt[2] {
			t.Errorf("%s from %s: %v %v", tt[1], tt[0], u, err)
		}
	}
}

func TestPages(t *testing.T) {
	var p Pages
	if p.Next("a") != nil || p.Next("b") != nil || p.Next("a") == nil {
		t.Error("a repeated page has to end the loop")
	}
	var long Pages
	n := 0
	for long.Next(fmt.Sprint(n)) == nil {
		n++
	}
	if n != MaxPages-1 {
		t.Errorf("the loop ended after %d pages", n+1)
	}
}

func TestGaps(t *testing.T) {
	g := &Gaps{Prefix: "aws"}
	denied := &Error{Op: "x", Status: 403, Problem: Problem{Kind: Denied, Message: "User arn:… is not allowed"}}
	Each(t.Context(), 4, []string{"g", "f", "e", "d", "c", "b", "a", "a"}, func(_ context.Context, name string) {
		g.Add("s3:GetBucketPolicy", "buckets", name, denied)
	})
	g.Add("ec2:DescribeInstances", "regions", "eu-west-1", &Error{Status: 503, Problem: Problem{Code: "Unavailable"}})
	g.Add("sqs:ListQueues", "regions", "a", denied)
	g.Add("sqs:ListQueues", "regions", "b", denied)
	g.Add("sqs:ListQueues", "regions", "c", nil)
	g.Say("the list of %s ended early", "roles")
	want := []string{
		"aws: ec2:DescribeInstances failed (HTTP 503 Unavailable) for eu-west-1",
		"aws: s3:GetBucketPolicy was denied for 7 buckets (a, b, c, d, e, …)",
		"aws: sqs:ListQueues was denied for 2 regions (a, b)",
		"aws: the list of roles ended early",
	}
	if got := g.Warnings(); !slices.Equal(got, want) {
		t.Errorf("warnings =\n%s", strings.Join(got, "\n"))
	}
}

func TestEachStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var n atomic.Int32
	Each(ctx, 1, make([]int, 1000), func(context.Context, int) {
		if n.Add(1) == 3 {
			cancel()
		}
	})
	if n.Load() > 5 {
		t.Errorf("%d calls after the context ended", n.Load())
	}
}

func TestErrorsHoldNoControlCharacters(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) })
	c, _ := client(Options{Explain: func(int, http.Header, []byte) Problem {
		return Problem{Code: "Denied\x1b[2J", Message: "no\x1b[2J\x07\u009b\u202e\u2028"}
	}})
	_, _, err := c.Do(t.Context(), "op", get(t, s.URL), sign)
	unprintable := func(r rune) bool { return !unicode.IsPrint(r) }
	if err == nil || strings.IndexFunc(err.Error(), unprintable) >= 0 {
		t.Errorf("error = %q", err)
	}
}

// A header, the query and a form are each hidden on their own.
func TestEveryCredentialOfARequestIsHidden(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		io.WriteString(w, r.Header.Get("X-Api-Key")+" "+r.URL.Query().Get("access_token")+" "+form.Get("client_secret"))
	})
	c, _ := client(Options{Explain: func(_ int, _ http.Header, body []byte) Problem { return Problem{Message: string(body)} }})
	r, _ := http.NewRequest("POST", s.URL+"/?access_token=query-"+secret, strings.NewReader("client_secret=form-"+secret))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Api-Key", "header-"+secret)
	_, _, err := c.Do(t.Context(), "op", r, nil)
	if err == nil || !strings.Contains(err.Error(), "[hidden] [hidden] [hidden]") || strings.Contains(err.Error(), secret) {
		t.Errorf("error = %v", err)
	}
}
