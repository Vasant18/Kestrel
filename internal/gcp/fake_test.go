package gcp

// A local stand-in for Google Cloud that gives documented answers.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Requests that a test tried to send beyond this machine.
var (
	escapedMu sync.Mutex
	escaped_  []string
)

func TestMain(m *testing.M) {
	guard = func(r *http.Request) error {
		if loopbackHost(r.URL.Hostname()) {
			return nil
		}
		escapedMu.Lock()
		defer escapedMu.Unlock()
		escaped_ = append(escaped_, r.Method+" "+r.URL.Scheme+"://"+r.URL.Host+r.URL.Path)
		return errors.New("a test may not leave this machine")
	}
	os.Exit(alone(m))
}

// alone puts a gcloud that only fails first on the path and gives the tests an
// empty home, so that a mistake in the code can not reach a real login.
func alone(m *testing.M) int {
	dir, err := os.MkdirTemp("", "kestrel-gcp")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "gcloud"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		panic(err)
	}
	for name, value := range map[string]string{
		"PATH": dir + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME": dir, "USERPROFILE": dir,
		"CLOUDSDK_CONFIG": dir, "GOOGLE_APPLICATION_CREDENTIALS": "",
	} {
		os.Setenv(name, value)
	}
	return m.Run()
}

// Fake answers by "METHOD host/path". What it does not know is a 404.
type Fake struct {
	URL string

	mu      sync.Mutex
	answers map[string]answer
	seen    []string
	unknown []string
	bodies  map[string]string // the last body sent to a key
}

type answer struct {
	status int
	body   string
}

// NewFake serves the fixture project.
func NewFake(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{answers: map[string]answer{}, bodies: map[string]string{}}
	for k, v := range fixture {
		f.answers[k] = answer{200, v}
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	f.URL = server.URL
	return f
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	key := r.Method + " " + r.Host + r.URL.EscapedPath()
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, key)
	f.bodies[key] = string(body)
	a, ok := f.answers[key]
	if !ok {
		f.unknown = append(f.unknown, key)
	}
	f.mu.Unlock()
	if r.Host == metadataHost {
		if r.Header.Get("Metadata-Flavor") != "Google" || !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
	} else if r.Method == http.MethodGet && r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not in the fake"}}`))
		return
	}
	w.WriteHeader(a.status)
	w.Write([]byte(a.body))
}

// Set changes one answer.
func (f *Fake) Set(key string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[key] = answer{status, body}
}

// Seen returns the requests so far.
func (f *Fake) Seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

// Body returns what was last sent to a key.
func (f *Fake) Body(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[key]
}

// Unknown returns the requests that had no answer.
func (f *Fake) Unknown() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.unknown)
}

func (f *Fake) saw(part string) bool {
	return slices.ContainsFunc(f.Seen(), func(s string) bool { return strings.Contains(s, part) })
}

const testToken = "test-access-token-000111"

// Options reach the fake with an empty home and environment, and take the token
// from a stand-in for gcloud.
func (f *Fake) Options(t testing.TB) Options {
	return Options{
		Project: "demo-project", Endpoint: f.URL, Home: t.TempDir(),
		Getenv: func(string) string { return "" },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte(testToken + "\n"), nil
		},
	}
}
