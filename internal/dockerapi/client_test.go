package dockerapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type daemon struct {
	mu      sync.Mutex
	methods []string
}

func serve(t *testing.T, h http.HandlerFunc) (*Client, *daemon) {
	t.Helper()
	// A short directory: Unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "kd")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.methods = append(d.methods, r.Method)
		d.mu.Unlock()
		h(w, r)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	c, err := New("unix://" + sock)
	if err != nil {
		t.Fatal(err)
	}
	return c, d
}

func TestReadsAndOnlySendsGET(t *testing.T) {
	c, d := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			io.WriteString(w, `{"ID":"engine","Name":"box"}`)
		case "/containers/json":
			io.WriteString(w, `[{"Id":"`+id+`"}]`)
		case "/containers/" + id + "/json":
			io.WriteString(w, `{"Id":"`+id+`","Name":"/web","Config":{"User":"0"},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8081"}]}}}`)
		case "/volumes/data":
			io.WriteString(w, `{"Options":{"device":"/","o":"bind"}}`)
		case "/events":
			io.WriteString(w, `{"Actor":{"ID":"`+id+`"}}`+"\n"+`{"Actor":{"ID":"nonsense"}}`+"\n")
		}
	})
	ctx := context.Background()
	if info, err := c.Info(ctx); err != nil || info.ID != "engine" {
		t.Fatalf("Info = %v, %v", info, err)
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 1 || list[0].ID != id {
		t.Fatalf("List = %v, %v", list, err)
	}
	got, err := c.Inspect(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "web" || got.NetworkSettings.Ports["80/tcp"][0].HostPort != "8081" {
		t.Errorf("unexpected container: name %q", got.Name)
	}
	volume, err := c.Volume(ctx, "data")
	if err != nil || volume.Options["device"] != "/" {
		t.Fatalf("Volume = %v, %v", volume, err)
	}
	var started []string
	if err := c.Started(ctx, func(s string) { started = append(started, s) }); err == nil {
		t.Error("Started returned nil for an ended stream")
	}
	if !slices.Equal(started, []string{id}) {
		t.Errorf("started = %v", started)
	}
	for _, m := range d.methods {
		if m != http.MethodGet {
			t.Errorf("sent %s", m)
		}
	}
}

func TestInspectRefusesAnythingButAFullID(t *testing.T) {
	c, d := serve(t, func(http.ResponseWriter, *http.Request) {})
	for _, bad := range []string{"", "web", id + "/../../volumes", "../json"} {
		if _, err := c.Inspect(context.Background(), bad); err == nil {
			t.Errorf("Inspect(%q) succeeded", bad)
		}
	}
	for _, bad := range []string{"", ".", "..", "../containers/json", "a/b", "a?b", strings.Repeat("a", 256)} {
		if _, err := c.Volume(context.Background(), bad); err == nil {
			t.Errorf("Volume(%q) succeeded", bad)
		}
	}
	if len(d.methods) != 0 {
		t.Errorf("%d requests were sent", len(d.methods))
	}
}

func TestErrorStatusAndBadHost(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"no\u001b[2J"}`)
	})
	_, err := c.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("error = %q", err)
	}
	if _, err := New("tcp://1.2.3.4:2375"); err == nil {
		t.Error("tcp host accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.List(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
}

func TestLargeAndBrokenLists(t *testing.T) {
	var body func(w io.Writer)
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { body(w) })

	// More than any one response may be: labels are as long as their writer likes.
	label := strings.Repeat("x", 1<<20)
	body = func(w io.Writer) {
		io.WriteString(w, "[")
		for range 40 {
			io.WriteString(w, `{"Id":"`+id+`","Labels":{"a":"`+label+`"}},`)
		}
		io.WriteString(w, `{"Id":"`+id+`"}]`)
	}
	list, err := c.List(context.Background())
	if err != nil || len(list) != 41 {
		t.Fatalf("List = %d, %v", len(list), err)
	}
	for _, bad := range []string{"", "{}", "null", `[{"Id":"` + id + `"}`, `[{"Id":"` + id + `"},`, `[{"Id":"` + id + `"}}`} {
		body = func(w io.Writer) { io.WriteString(w, bad) }
		if list, err := c.List(context.Background()); err == nil {
			t.Errorf("List of %q = %v, want an error", bad, list)
		}
	}
}
