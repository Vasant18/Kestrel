package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const canary = "canary-9f3a7c1e5b"

var testID = strings.Repeat("ab", 32)

// fakeDocker serves one container, or none when inspect is empty.
func fakeDocker(t *testing.T, inspect string) string {
	t.Helper()
	// Unix socket paths are short, shorter than t.TempDir can be.
	dir, err := os.MkdirTemp("", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/info":
			io.WriteString(w, `{"ID":"engine-1","Name":"host"}`)
		case r.URL.Path == "/containers/json" && inspect == "":
			io.WriteString(w, "[]")
		case r.URL.Path == "/containers/json":
			io.WriteString(w, `[{"Id":"`+testID+`"}]`)
		case r.URL.Path == "/containers/"+testID+"/json":
			io.WriteString(w, inspect)
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return "unix://" + socket
}

func container(published bool) string {
	ports := `{}`
	if published {
		ports = `{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8081"}]}`
	}
	return `{"Id":"` + testID + `","Name":"/web","Image":"sha256:` + testID + `",` +
		`"Config":{"Image":"web","User":"app","Env":["API_TOKEN=` + canary + `"]},` +
		`"HostConfig":{},"Mounts":[],"NetworkSettings":{"Ports":` + ports + `}}`
}

type result struct {
	code           int
	stdout, stderr string
}

func kestrel(t *testing.T, env map[string]string, args ...string) result {
	t.Helper()
	return kestrelIn(t, app{getenv: func(k string) string { return env[k] }}, args...)
}

// kestrelIn keeps every run away from the logins of whoever runs the tests: the
// home directory is empty, and a command line tool of a provider is a failure.
func kestrelIn(t *testing.T, a app, args ...string) result {
	t.Helper()
	var out, errs bytes.Buffer
	a.stdout, a.stderr = &out, &errs
	if a.stdin == nil {
		a.stdin = strings.NewReader("")
	}
	if a.getenv == nil {
		a.getenv = func(string) string { return "" }
	}
	if a.home == "" {
		a.home = t.TempDir()
	}
	if a.exec == nil {
		a.exec = func(_ context.Context, name string, _ ...string) ([]byte, error) {
			t.Errorf("%v: ran %s", args, name)
			return nil, errors.New("not here")
		}
	}
	code := a.run(context.Background(), args)
	return result{code, out.String(), errs.String()}
}

func scanArgs(t *testing.T, host string, more ...string) []string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "k.db")
	return append([]string{"scan", "--skip-cve", "--db", db, "--docker-host", host}, more...)
}

// receiver is a webhook that keeps what it is sent.
func receiver(t *testing.T, status int) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(body))
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s.URL + "/hook/" + canary + "url", func() []string {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

func TestScanExitCodes(t *testing.T) {
	for name, tt := range map[string]struct {
		inspect string
		code    int
		says    string
	}{
		"nothing running":      {"", exitOK, "There was nothing there to check."},
		"nothing but unjudged": {container(false), exitIncomplete, "not a clean result"},
		"a finding":            {container(true), exitFindings, "TOXIC-003"},
	} {
		t.Run(name, func(t *testing.T) {
			got := kestrel(t, nil, scanArgs(t, fakeDocker(t, tt.inspect))...)
			if got.code != tt.code || !strings.Contains(got.stdout, tt.says) {
				t.Errorf("exit %d, want %d with %q\n%s%s", got.code, tt.code, tt.says, got.stdout, got.stderr)
			}
		})
	}
}

func TestSecretValueReachesNoOutput(t *testing.T) {
	host := fakeDocker(t, container(true))
	for _, format := range []string{"table", "json", "csv", "sarif"} {
		url, sent := receiver(t, 200)
		db := filepath.Join(t.TempDir(), "k.db")
		got := kestrel(t, nil, "scan", "--skip-cve", "--db", db, "--docker-host", host,
			"--format", format, "--webhook", url)
		if got.code != exitFindings || len(sent()) != 1 {
			t.Fatalf("%s: exit %d, %d posts\n%s", format, got.code, len(sent()), got.stderr)
		}
		if (format == "json" || format == "sarif") && !json.Valid([]byte(got.stdout)) {
			t.Errorf("%s: not JSON:\n%s", format, got.stdout)
		}
		all := got.stdout + got.stderr + sent()[0]
		files, err := filepath.Glob(db + "*")
		if err != nil || len(files) == 0 {
			t.Fatal("no database", err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			all += string(data)
		}
		if strings.Contains(all, canary) {
			t.Errorf("%s: the secret or the webhook path leaked", format)
		}
		if !strings.Contains(all, "API_TOKEN") {
			t.Errorf("%s: the secret was not reported by name", format)
		}
	}
}

func TestWebhookFromEnvironment(t *testing.T) {
	url, sent := receiver(t, 200)
	env := map[string]string{webhookEnv: url}
	kestrel(t, env, scanArgs(t, fakeDocker(t, ""))...)
	if len(sent()) != 0 {
		t.Errorf("a clean scan was posted: %s", sent())
	}
	kestrel(t, env, scanArgs(t, fakeDocker(t, container(false)))...)
	if len(sent()) != 1 || !strings.Contains(sent()[0], `"complete":false`) {
		t.Errorf("an incomplete scan must be posted as such: %s", sent())
	}
}

func TestFailedWebhookIsAnErrorThatHidesTheURL(t *testing.T) {
	url, _ := receiver(t, 500)
	got := kestrel(t, nil, scanArgs(t, fakeDocker(t, container(true)), "--webhook", url)...)
	if got.code != exitError || !strings.Contains(got.stderr, "status 500") {
		t.Errorf("exit %d: %s", got.code, got.stderr)
	}
	if strings.Contains(got.stderr, canary) {
		t.Errorf("URL in the error: %s", got.stderr)
	}
}

func TestMistakesAreRefused(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(bad, []byte("static_rule: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "k.db")
	only := func(section, rule string) string {
		file := filepath.Join(t.TempDir(), section+".yaml")
		if err := os.WriteFile(file, []byte(section+":\n  - {id: A, severity: HIGH, title: t, "+rule+"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for name, args := range map[string][]string{
		"scan without static rules":   {"scan", "--skip-cve", "--db", db, "--docker-host", fakeDocker(t, container(true)), "--rules", only("runtime_rules", "match_binaries: [sh]")},
		"watch without runtime rules": {"watch", "--db", db, "--rules", only("static_rules", "conditions: {is_root: true}")},
		"no command":                  {},
		"unknown command":             {"https://hooks.example/" + canary},
		"stray argument":              {"scan", "https://hooks.example/" + canary},
		"unknown flag":                {"scan", "--nope"},
		"format":                      {"scan", "--format", "xml", "--db", db},
		"rules":                       {"scan", "--rules", bad, "--db", db},
		"watch rules":                 {"watch", "--rules", bad, "--db", db},
		"remote docker":               {"scan", "--docker-host", "tcp://127.0.0.1:2375", "--db", db},
		"no docker":                   {"scan", "--docker-host", "unix:///nonexistent.sock", "--db", db},
		"plain webhook":               {"scan", "--webhook", "http://hooks.example/" + canary, "--db", db},
		"empty address":               {"serve", "--addr", "", "--db", db},
		"port":                        {"serve", "--port", "70000", "--db", db},
		"missing database":            {"serve", "--db", "/nonexistent/k.db"},
	} {
		got := kestrel(t, nil, args...)
		if strings.Contains(name, "without") && !strings.Contains(got.stderr, "nothing to") {
			t.Errorf("%s: %s", name, got.stderr)
		}
		if got.code != exitError || got.stderr == "" {
			t.Errorf("%s: exit %d %q", name, got.code, got.stderr)
		}
		if strings.Contains(got.stderr+got.stdout, canary) {
			t.Errorf("%s: echoed an argument: %s", name, got.stderr)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"scan", "-h"}} {
		if got := kestrel(t, nil, args...); got.code != exitOK {
			t.Errorf("%v: exit %d", args, got.code)
		}
	}
	got := kestrel(t, nil, "--version")
	if got.code != exitOK || got.stdout != "kestrel dev (none, unknown)\n" {
		t.Errorf("%d %q", got.code, got.stdout)
	}
}

func TestWatchNeedsLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("the sensor runs here")
	}
	got := kestrel(t, nil, "watch", "--db", filepath.Join(t.TempDir(), "k.db"))
	if got.code != exitError || !strings.Contains(got.stderr, "needs Linux") {
		t.Errorf("%d %q", got.code, got.stderr)
	}
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestServeShowsTheLastScan(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	kestrel(t, nil, "scan", "--skip-cve", "--db", db, "--docker-host", fakeDocker(t, container(true)))

	for addr, warns := range map[string]bool{"127.0.0.1": false, "0.0.0.0": true} {
		var errs safeBuffer
		a := app{stdout: io.Discard, stderr: &errs, getenv: func(string) string { return "" }}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan int, 1)
		go func() { done <- a.run(ctx, []string{"serve", "--addr", addr, "--port", "0", "--db", db}) }()

		var port string
		listening := regexp.MustCompile(`dashboard on http://\S*:(\d+)\n`)
		for deadline := time.Now().Add(5 * time.Second); port == ""; time.Sleep(10 * time.Millisecond) {
			if m := listening.FindStringSubmatch(errs.String()); m != nil {
				port = m[1]
			} else if time.Now().After(deadline) {
				t.Fatalf("%s: not listening: %s", addr, errs.String())
			}
		}
		res, err := http.Get("http://127.0.0.1:" + port + "/api/findings")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || !strings.Contains(string(body), "TOXIC-003") {
			t.Errorf("%s: %d %s", addr, res.StatusCode, body)
		}
		cancel()
		if code := <-done; code != exitOK {
			t.Errorf("%s: exit %d", addr, code)
		}
		if got := strings.Contains(errs.String(), "WARNING"); got != warns {
			t.Errorf("%s: warning %v: %s", addr, got, errs.String())
		}
	}
}
