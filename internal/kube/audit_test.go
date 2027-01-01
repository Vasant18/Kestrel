package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func auditLine(id, stage string, fields m) string {
	event := m{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": id, "stage": stage, "verb": "get",
		"user":       m{"username": "system:serviceaccount:shop:web", "groups": []any{"system:serviceaccounts"}},
		"requestURI": "/api/v1/namespaces/shop/secrets/db", "stageTimestamp": "2026-12-31T10:00:00.000001Z",
		"objectRef":      m{"resource": "secrets", "namespace": "shop", "name": "db"},
		"responseStatus": m{"code": 200}, "sourceIPs": []any{"192.0.2.10"}, "userAgent": "kubectl/v1.33",
	}
	for k, v := range fields {
		event[k] = v
	}
	out, _ := json.Marshal(event)
	return string(out)
}

func TestParseAudit(t *testing.T) {
	body := "body-" + "secret-value"
	exec := m{"verb": "create", "objectRef": m{"resource": "pods", "subresource": "exec", "namespace": "shop", "name": "p"},
		"requestURI": "/api/v1/namespaces/shop/pods/p/exec?command=" + body, "responseStatus": m{"code": 101}}
	tests := []struct {
		name, line string
		ok         bool
		want       string // action, actor kind, target, succeeded, root, anonymous
	}{
		{"read a secret", auditLine("1", "ResponseComplete", m{"responseObject": m{"data": body}, "requestObject": m{"data": body}}), true,
			"kubernetes:get secrets|service_account|shop/db|true|false|false"},
		{"refused", auditLine("2", "ResponseComplete", m{"responseStatus": m{"code": 403}}), true,
			"kubernetes:get secrets|service_account|shop/db|false|false|false"},
		{"exec starts", auditLine("3", "ResponseStarted", exec), true, "kubernetes:create pods/exec|service_account|shop/p|true|false|false"},
		{"another stage", auditLine("4", "ResponseStarted", nil), false, ""},
		{"received", auditLine("5", "RequestReceived", nil), false, ""},
		{"empty", "  \n", false, ""},
		{"anonymous", auditLine("6", "ResponseComplete", m{"user": m{"username": "system:anonymous", "groups": []any{"system:unauthenticated"}},
			"objectRef": nil, "requestURI": "/version?timeout=32s", "responseStatus": nil}), true, "kubernetes:get /version|anonymous|||false|true"},
		{"masters", auditLine("7", "ResponseComplete", m{"user": m{"username": "admin", "groups": []any{"system:masters"}},
			"verb": "create", "objectRef": m{"resource": "clusterrolebindings", "name": "x"}}), true,
			"kubernetes:create clusterrolebindings|user|x|true|true|false"},
		{"a kubelet", auditLine("8", "ResponseComplete", m{"user": m{"username": "system:node:n1"}, "verb": "list",
			"objectRef": m{"resource": "pods", "namespace": "shop"}}), true, "kubernetes:list pods|node|shop|true|false|false"},
	}
	flag := func(b *bool) string {
		if b == nil {
			return ""
		}
		return fmt.Sprint(*b)
	}
	for _, tt := range tests {
		e, ok, err := ParseAudit([]byte(tt.line))
		if err != nil || ok != tt.ok {
			t.Errorf("%s: %v %v", tt.name, ok, err)
			continue
		}
		if !ok {
			continue
		}
		got := strings.Join([]string{e.Action, e.ActorKind, e.Target, flag(e.Succeeded), flag(e.Root), flag(e.Anonymous)}, "|")
		if got != tt.want {
			t.Errorf("%s: %s", tt.name, got)
		}
		text, _ := json.Marshal(e)
		if strings.Contains(string(text), body) {
			t.Errorf("%s: a body or a query is in the event: %s", tt.name, text)
		}
		if e.Provider != "kubernetes" || e.SourceAddress != "192.0.2.10" || e.Time.IsZero() || e.ID == "" || e.MFA != nil {
			t.Errorf("%s: %+v", tt.name, e)
		}
	}
	for _, bad := range []string{"{", "[]", `{"kind":"Pod"}`, `"x"`} {
		if _, ok, err := ParseAudit([]byte(bad)); ok || err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}

	e, _, _ := ParseAudit([]byte(auditLine("9", "ResponseComplete", nil)))
	in := InCluster("c", e)
	if in.Actor != "identity:kubernetes:c/shop/serviceaccount/web" || in.Account != "c" || InCluster("", e).Actor != "system:serviceaccount:shop:web" {
		t.Errorf("actor %q", in.Actor)
	}
	e.Actor, e.ActorKind = "jane@example.com", model.IdentityUser
	if got := InCluster("c", e).Actor; got != "identity:kubernetes:c/user/jane@example.com" {
		t.Errorf("actor %q", got)
	}
}

func TestFollowAudit(t *testing.T) {
	old := pollEvery
	pollEvery = 5 * time.Millisecond
	t.Cleanup(func() { pollEvery = old })

	path := filepath.Join(t.TempDir(), "audit.log")
	write := func(flags int, text string) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|flags, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	line := func(id string) string { return auditLine(id, "ResponseComplete", nil) }
	write(0, line("a")+"\nnot json\n"+auditLine("long", "ResponseComplete", m{"userAgent": strings.Repeat("x", maxAuditLine)})+"\n"+line("b"))

	// Once: what is there, the last line without a newline too, and a word about
	// what could not be read.
	var got []string
	collect := func(e model.ActivityEvent) error { got = append(got, e.ID); return nil }
	err := FollowAudit(context.Background(), path, true, collect)
	if err == nil || !strings.Contains(err.Error(), "2 lines") || strings.Join(got, " ") != "a b" {
		t.Fatalf("once: %v %v", got, err)
	}

	// Following: a line written in two parts, a rotation and a truncation.
	write(os.O_TRUNC, line("1")+"\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := []string{}
	events := make(chan string, 100)
	done := make(chan error, 1)
	go func() {
		done <- FollowAudit(ctx, path, false, func(e model.ActivityEvent) error {
			mu.Lock()
			seen = append(seen, e.ID)
			mu.Unlock()
			events <- e.ID
			return nil
		})
	}()
	await := func(want string) {
		t.Helper()
		select {
		case id := <-events:
			if id != want {
				t.Fatalf("event %s, want %s", id, want)
			}
		case <-ctx.Done():
			t.Fatalf("no event %s, after %v", want, seen)
		}
	}
	await("1")
	second := line("2")
	write(os.O_APPEND, second[:20])
	time.Sleep(20 * time.Millisecond)
	write(os.O_APPEND, second[20:]+"\n")
	await("2")
	write(os.O_APPEND, line("3")+"\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(0, line("4")+"\n")
	await("3")
	await("4")
	write(os.O_TRUNC, "")
	time.Sleep(20 * time.Millisecond)
	write(os.O_APPEND, line("5")+"\n")
	await("5")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("end: %v", err)
	}

	stop := errors.New("stop")
	if err := FollowAudit(context.Background(), path, true, func(model.ActivityEvent) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("emit: %v", err)
	}
	write(os.O_TRUNC, strings.Repeat("plain text\n", maxBadLines+1))
	if err := FollowAudit(context.Background(), path, false, collect); err == nil || !strings.Contains(err.Error(), "audit log") {
		t.Errorf("not an audit log: %v", err)
	}
	for _, p := range []string{os.DevNull, t.TempDir(), path + ".none"} {
		if err := FollowAudit(context.Background(), p, true, collect); err == nil {
			t.Errorf("%s was followed", p)
		}
	}
}

// While following, what is dropped is said as it happens, and not once a line.
func TestFollowAuditSaysWhatItDrops(t *testing.T) {
	old, every, report := pollEvery, reportEvery, auditReport
	var mu sync.Mutex
	said := []string{}
	pollEvery, reportEvery = 5*time.Millisecond, 200*time.Millisecond
	auditReport = func(message string) {
		mu.Lock()
		defer mu.Unlock()
		said = append(said, message)
	}
	t.Cleanup(func() { pollEvery, reportEvery, auditReport = old, every, report })
	messages := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(said, "\n")
	}
	until := func(what string) {
		t.Helper()
		for range 400 {
			if strings.Contains(messages(), what) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("never said %q; said %q", what, messages())
	}

	long := auditLine("long", "ResponseComplete", m{"userAgent": strings.Repeat("x", maxAuditLine)})
	path := writeFile(t, "audit.log", long+"\ngarbage\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- FollowAudit(ctx, path, false, func(model.ActivityEvent) error { return nil }) }()
	until("2 lines")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// What follows soon after waits for the next report.
	for range 3 {
		if _, err := f.WriteString("more garbage\n"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if n := strings.Count(messages(), "\n"); n != 0 {
		t.Errorf("a report for every line: %q", messages())
	}
	until("3 lines")
	// What is not yet reported when it ends is reported then.
	if _, err := f.WriteString("last garbage\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	cancel()
	<-done
	until("1 line ")
	if strings.Contains(messages(), "garbage") {
		t.Errorf("a line is quoted: %q", messages())
	}
}
