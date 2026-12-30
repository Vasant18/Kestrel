package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	secretPath  = "/T000/SECRETPATH"
	secretQuery = "?token=SECRETQUERY"
)

// receiver is a loopback webhook that records request bodies.
func receiver(t *testing.T, h http.HandlerFunc) (*Webhook, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(data))
		mu.Unlock()
		if h != nil {
			h(rw, r)
		}
	}))
	t.Cleanup(srv.Close)
	w, err := NewWebhook(srv.URL + secretPath + secretQuery)
	if err != nil {
		t.Fatal(err)
	}
	return w, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), bodies...)
	}
}

func assertNoSecret(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if s := e.Error(); strings.Contains(s, "SECRET") {
			t.Fatalf("the URL leaked: %s", s)
		}
	}
}

func TestNewWebhook(t *testing.T) {
	for _, ok := range []string{"https://example.com/x", "http://localhost:9/x", "http://127.0.0.1:9/x", "http://[::1]:9/x"} {
		if _, err := NewWebhook(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	bad := []string{
		"http://example.com" + secretPath + secretQuery,
		"http://10.0.0.1" + secretPath,
		"http://localhost.example.com" + secretPath,
		"ftp://example.com" + secretPath,
		"example.com" + secretPath,
		"https://" + secretPath,
		"https://exa mple.com" + secretPath,
		"https://example.com" + secretPath + "%zz",
		"://" + secretPath,
	}
	for _, raw := range bad {
		_, err := NewWebhook(raw)
		if err == nil {
			t.Errorf("%s accepted", raw)
			continue
		}
		assertNoSecret(t, err)
	}
}

func TestShapeFollowsTheHost(t *testing.T) {
	tests := map[string]webhookKind{
		"https://hooks.slack.com/services/a":   kindSlack,
		"https://HOOKS.SLACK.COM/services/a":   kindSlack,
		"https://discord.com/api/webhooks/1/a": kindDiscord,
		"https://discord.com/other":            kindJSON,
		"https://hooks.slack.com.example/a":    kindJSON,
		"https://example.com/api/webhooks/1/a": kindJSON,
	}
	for raw, want := range tests {
		w, err := NewWebhook(raw)
		if err != nil {
			t.Fatal(err)
		}
		if w.kind != want {
			t.Errorf("%s: kind %d, want %d", raw, w.kind, want)
		}
	}
}

func TestGenericPayloads(t *testing.T) {
	w, bodies := receiver(t, nil)
	findings, _ := hostileFindings()
	if err := w.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	if err := w.SendAlert(context.Background(), hostileAlert()); err != nil {
		t.Fatal(err)
	}
	got := bodies()
	var f findingsDocument
	if err := json.Unmarshal([]byte(got[0]), &f); err != nil {
		t.Fatal(err)
	}
	if f.Kind != "findings" || f.Complete || len(f.Findings) != 1 {
		t.Errorf("findings payload = %s", got[0])
	}
	var a alertDocument
	if err := json.Unmarshal([]byte(got[1]), &a); err != nil {
		t.Fatal(err)
	}
	if a.Kind != "alert" || a.Alert.Event.ContainerName != hostile {
		t.Errorf("alert payload = %s", got[1])
	}
}

func chatText(t *testing.T, body, field string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	s, ok := m[field].(string)
	if !ok {
		t.Fatalf("no %s in %s", field, body)
	}
	return s
}

func TestSlackCannotBeMadeToMention(t *testing.T) {
	w, bodies := receiver(t, nil)
	w.kind = kindSlack
	findings, _ := hostileFindings()
	w.Warnings = []string{hostile}
	if err := w.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	if err := w.SendAlert(context.Background(), hostileAlert()); err != nil {
		t.Fatal(err)
	}
	for _, body := range bodies() {
		text := chatText(t, body, "text")
		assertPrintable(t, text)
		if strings.ContainsAny(text, "<>") {
			t.Errorf("unescaped angle bracket: %q", text)
		}
		if !strings.Contains(text, "&lt;!channel&gt;") {
			t.Errorf("escaped mention missing: %q", text)
		}
	}
	if !strings.Contains(chatText(t, bodies()[0], "text"), "INCOMPLETE") {
		t.Error("incompleteness is not stated")
	}
}

func TestDiscordMentionsAndLinksAreOff(t *testing.T) {
	w, bodies := receiver(t, nil)
	w.kind = kindDiscord
	if err := w.SendAlert(context.Background(), hostileAlert()); err != nil {
		t.Fatal(err)
	}
	body := bodies()[0]
	if !strings.Contains(body, `"allowed_mentions":{"parse":[]}`) {
		t.Errorf("mentions are not disabled: %s", body)
	}
	text := chatText(t, body, "content")
	assertPrintable(t, text)
	if strings.Contains(text, "[click](") {
		t.Errorf("a masked link survived: %q", text)
	}
}

func TestLongChatMessagesSayWhatWasLeftOut(t *testing.T) {
	w, bodies := receiver(t, nil)
	w.kind = kindDiscord
	findings := make([]model.Finding, 50)
	for i := range findings {
		findings[i] = model.Finding{RuleID: "TOXIC-001", Severity: "HIGH", Title: "t", Description: strings.Repeat("é", 300)}
	}
	if err := w.SendFindings(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	text := chatText(t, bodies()[0], "content")
	if n := utf8.RuneCountInString(text); n > discordLimit {
		t.Errorf("%d characters", n)
	}
	if !strings.Contains(text, "more lines not shown") || !strings.Contains(text, "50 findings") {
		t.Errorf("text = %q", text)
	}
}

func TestFailuresDoNotNameTheURL(t *testing.T) {
	ctx := context.Background()
	alert := hostileAlert()

	t.Run("status", func(t *testing.T) {
		w, _ := receiver(t, func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusNotFound)
			io.WriteString(rw, r.URL.String())
		})
		err := w.SendAlert(ctx, alert)
		assertNoSecret(t, err)
		if !strings.Contains(err.Error(), "status 404") || !strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		followed := false
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
		defer target.Close()
		for _, code := range []int{301, 302, 303, 307, 308} {
			w, _ := receiver(t, func(rw http.ResponseWriter, r *http.Request) {
				http.Redirect(rw, r, target.URL+r.URL.RequestURI(), code)
			})
			err := w.SendAlert(ctx, alert)
			assertNoSecret(t, err)
			if !strings.Contains(err.Error(), "redirect refused") {
				t.Errorf("%d: error = %v", code, err)
			}
		}
		if followed {
			t.Error("a redirect was followed")
		}
	})

	t.Run("unreadable redirect", func(t *testing.T) {
		w, _ := receiver(t, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Location", "http://%zz"+r.URL.RequestURI())
			rw.WriteHeader(http.StatusFound)
		})
		assertNoSecret(t, w.SendAlert(ctx, alert))
	})

	t.Run("refused connection", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		w, err := NewWebhook(url + secretPath + secretQuery)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, w.SendAlert(ctx, alert))
	})

	t.Run("untrusted certificate", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		w, err := NewWebhook(srv.URL + secretPath + secretQuery)
		if err != nil {
			t.Fatal(err)
		}
		err = w.SendAlert(ctx, alert)
		assertNoSecret(t, err)
		if !strings.Contains(err.Error(), "certificate") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("timeout and cancel", func(t *testing.T) {
		release := make(chan struct{})
		w, _ := receiver(t, func(http.ResponseWriter, *http.Request) { <-release })
		t.Cleanup(func() { close(release) })
		if w.client.Timeout != 10*time.Second {
			t.Errorf("timeout = %v", w.client.Timeout)
		}
		w.client.Timeout = 50 * time.Millisecond
		err := w.SendAlert(ctx, alert)
		assertNoSecret(t, err)
		if !strings.Contains(err.Error(), "timed out") {
			t.Errorf("error = %v", err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		err = w.SendAlert(cancelled, alert)
		assertNoSecret(t, err)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v", err)
		}
	})
}

func TestFindingsComeBeforeWarnings(t *testing.T) {
	w, bodies := receiver(t, nil)
	w.kind = kindDiscord
	for range 30 {
		w.Warnings = append(w.Warnings, strings.Repeat("noise ", 40))
	}
	err := w.SendFindings(context.Background(), []model.Finding{{RuleID: "TOXIC-001", Severity: "CRITICAL", Title: "exposed secret"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := chatText(t, bodies()[0], "content"); !strings.Contains(text, "exposed secret") || !strings.Contains(text, "INCOMPLETE") {
		t.Errorf("text = %q", text)
	}
}
