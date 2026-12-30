// Package dockerapi is a small read-only client for the Docker Engine API over
// its Unix socket. It can only send GET requests.
package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/sanitize"
)

const (
	defaultHost = "unix:///var/run/docker.sock"
	maxResponse = 32 << 20
	// The list repeats every container's labels, which whoever starts one chooses.
	maxList        = 512 << 20
	requestTimeout = 30 * time.Second
)

type Client struct {
	socket string
	http   *http.Client
}

// Summary is one entry of the container list.
type Summary struct {
	ID string `json:"Id"`
}

// Container is the part of a container's inspect data Kestrel reads. Config.Env
// holds secrets: never print or log a Container.
type Container struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"` // sha256:...

	Config struct {
		Image        string              `json:"Image"`
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Labels       map[string]string   `json:"Labels"`
		Healthcheck  struct {
			Test     []string      `json:"Test"`
			Interval time.Duration `json:"Interval"`
		} `json:"Healthcheck"`
	} `json:"Config"`

	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		CapAdd      []string `json:"CapAdd"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
	} `json:"HostConfig"`

	Mounts []Mount `json:"Mounts"`

	NetworkSettings struct {
		// Keyed by "80/tcp"; nil or empty when the port is not published.
		Ports map[string][]PortBinding `json:"Ports"`
	} `json:"NetworkSettings"`
}

type Mount struct {
	Type        string `json:"Type"` // bind, volume, tmpfs
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
	Name        string `json:"Name"`   // of a volume
	Driver      string `json:"Driver"` // of a volume
}

// Volume is the part of a volume's inspect data Kestrel reads.
type Volume struct {
	Options map[string]string `json:"Options"`
}

type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

var (
	containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	volumeName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
)

// New returns a client for a unix:// address. An empty host means DOCKER_HOST,
// then the default socket.
func New(host string) (*Client, error) {
	if host == "" {
		host = os.Getenv("DOCKER_HOST")
	}
	if host == "" {
		host = defaultHost
	}
	socket, ok := strings.CutPrefix(host, "unix://")
	if !ok || socket == "" {
		return nil, errors.New("docker: only unix:// addresses are supported")
	}
	c := &Client{socket: socket}
	c.http = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect refused")
		},
	}
	return c, nil
}

// Host is the address this client talks to.
func (c *Client) Host() string { return "unix://" + c.socket }

// get is the only way this package talks to Docker.
func (c *Client) get(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	u := url.URL{Scheme: "http", Host: "docker", Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: cannot reach %s (is Docker running, and may this user open the socket?): %w", c.socket, err)
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		var msg struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&msg)
		return nil, fmt.Errorf("docker: %s: %s %s", path, res.Status, sanitize.Text(msg.Message, 200))
	}
	return res, nil
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, into any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	res, err := c.get(ctx, path, query)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("docker: %s: %w", path, err)
	}
	if len(data) > maxResponse {
		return fmt.Errorf("docker: %s: response is larger than %d MiB", path, maxResponse>>20)
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("docker: %s: unreadable response", path)
	}
	return nil
}

// Info is what Docker says about the machine it runs on.
type Info struct {
	ID   string `json:"ID"`
	Name string `json:"Name"`
}

func (c *Client) Info(ctx context.Context) (Info, error) {
	var out Info
	err := c.getJSON(ctx, "/info", nil, &out)
	return out, err
}

// List returns the running containers.
func (c *Client) List(ctx context.Context) ([]Summary, error) {
	const path = "/containers/json"
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	res, err := c.get(ctx, path, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	// One entry at a time, keeping only the id.
	limited := &io.LimitedReader{R: res.Body, N: maxList + 1}
	dec := json.NewDecoder(limited)
	unreadable := func() error {
		if limited.N <= 0 {
			return fmt.Errorf("docker: %s: response is larger than %d MiB", path, maxList>>20)
		}
		return fmt.Errorf("docker: %s: unreadable response", path)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, unreadable()
	}
	var out []Summary
	for dec.More() {
		var s Summary
		if err := dec.Decode(&s); err != nil {
			return nil, unreadable()
		}
		out = append(out, s)
	}
	// A list that stops short must not pass for a whole one.
	if _, err := dec.Token(); err != nil {
		return nil, unreadable()
	}
	return out, nil
}

// Inspect returns one container by its full id.
func (c *Client) Inspect(ctx context.Context, id string) (*Container, error) {
	if !containerID.MatchString(id) {
		return nil, errors.New("docker: not a full container id")
	}
	var out Container
	if err := c.getJSON(ctx, "/containers/"+id+"/json", nil, &out); err != nil {
		return nil, err
	}
	out.Name = strings.TrimPrefix(out.Name, "/")
	return &out, nil
}

// Volume returns one volume by name.
func (c *Client) Volume(ctx context.Context, name string) (*Volume, error) {
	if !volumeName.MatchString(name) {
		return nil, errors.New("docker: not a volume name")
	}
	var out Volume
	if err := c.getJSON(ctx, "/volumes/"+name, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Started calls fn with the id of every container that starts, until ctx ends
// or the stream breaks.
func (c *Client) Started(ctx context.Context, fn func(id string)) error {
	q := url.Values{"filters": {`{"type":["container"],"event":["start"]}`}}
	res, err := c.get(ctx, "/events", q)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	dec := json.NewDecoder(res.Body)
	for {
		var ev struct {
			Actor struct {
				ID string `json:"ID"`
			} `json:"Actor"`
		}
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("docker: event stream ended: %w", err)
		}
		if containerID.MatchString(ev.Actor.ID) {
			fn(ev.Actor.ID)
		}
	}
}
