// Package gcp reads one Google Cloud project: what is in it, who can reach it
// and who can do what. It only reads; ops.go lists everything it sends.
package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

// Options say which project to read and, for tests, where the world is.
type Options struct {
	Project    string // id or number; else from the environment or the credential
	SampleData bool
	Getenv     func(string) string // nil: os.Getenv
	Home       string              // "": os.UserHomeDir
	Endpoint   string              // for tests: a loopback URL that receives every request
	Run        func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (o Options) getenv(name string) string {
	if o.Getenv != nil {
		return o.Getenv(name)
	}
	return os.Getenv(name)
}

// Collector reads one project.
type Collector struct {
	o          Options
	c          *client
	credential string
	project    project
	unread     error // why the project itself could not be read
}

// project is a project as Resource Manager gives it.
type project struct {
	Name        string            `json:"name"` // projects/<number>
	ProjectID   string            `json:"projectId"`
	Parent      string            `json:"parent"` // folders/N or organizations/N
	State       string            `json:"state"`
	DisplayName string            `json:"displayName"`
	Labels      map[string]string `json:"labels"`
	CreateTime  string            `json:"createTime"`
}

func (p project) number() string {
	n, _ := strings.CutPrefix(p.Name, "projects/")
	return n
}

// A project id, a project number, or an old id under a domain.
var projectName = regexp.MustCompile(`^([a-z0-9.-]{1,63}:)?[a-z0-9][a-z0-9-]{3,62}$`)

func connect(ctx context.Context, o Options) (*client, login, error) {
	c, err := newClient(o.Endpoint)
	if err != nil {
		return nil, login{}, err
	}
	l, err := signIn(ctx, c, o)
	if err != nil {
		return nil, login{}, err
	}
	c.token = &tokenSource{fetch: l.fetch}
	if quota := cmp.Or(o.getenv("GOOGLE_CLOUD_QUOTA_PROJECT"), l.quota); projectName.MatchString(quota) {
		c.quota = quota
	}
	return c, l, nil
}

// New signs in and finds the project.
func New(ctx context.Context, o Options) (*Collector, error) {
	c, l, err := connect(ctx, o)
	if err != nil {
		return nil, err
	}
	id := cmp.Or(o.Project, o.getenv("GOOGLE_CLOUD_PROJECT"), o.getenv("CLOUDSDK_CORE_PROJECT"), o.getenv("GCLOUD_PROJECT"), l.project)
	if id == "" {
		return nil, errors.New("gcp: no project is named; give --project or set GOOGLE_CLOUD_PROJECT")
	}
	if !projectName.MatchString(id) {
		return nil, fmt.Errorf("gcp: %q is not a project id", model.Short(id, 80))
	}
	col := &Collector{o: o, c: c, credential: l.name}
	err = c.getJSON(ctx, "projects.get", "cloudresourcemanager.googleapis.com", "/v3/projects/"+url.PathEscape(id), nil, &col.project)
	switch kind := fetch.KindOf(err); {
	case err == nil:
		if !projectName.MatchString(col.project.ProjectID) {
			return nil, errors.New("gcp: the answer about the project holds no project id")
		}
		id = col.project.ProjectID
	case (kind == fetch.Denied && statusOf(err) == 403) || kind == fetch.Off || fetch.CodeOf(err) == codeQuotaDisabled:
		// The resources may still be readable.
		col.unread = err
		col.project = project{}
	default:
		return nil, fmt.Errorf("gcp: project %s: %w", id, err)
	}
	col.project.ProjectID = id
	own := []string{id}
	if n := col.project.number(); n != "" {
		own = append(own, n)
	}
	c.own.Store(&own)
	return col, nil
}

func statusOf(err error) int {
	var e *fetch.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// Source names the project.
func (c *Collector) Source() model.Source {
	return projectSource(c.project)
}

func projectSource(p project) model.Source {
	return model.Source{Kind: model.SourceGCP, ID: p.ProjectID, Label: cmp.Or(model.Short(p.DisplayName, 100), p.ProjectID)}
}

// Credential says which credential was used, never its value.
func (c *Collector) Credential() string { return c.credential }

// Projects lists the active projects the credential can see.
func Projects(ctx context.Context, o Options) ([]model.Source, error) {
	c, _, err := connect(ctx, o)
	if err != nil {
		return nil, err
	}
	found, err := list[project](ctx, c, "projects.search", "cloudresourcemanager.googleapis.com", "/v3/projects:search",
		url.Values{"query": {"state:ACTIVE"}}, "projects")
	if err != nil {
		return nil, fmt.Errorf("gcp: the projects could not be listed: %w", err)
	}
	var out []model.Source
	for _, p := range found {
		if projectName.MatchString(p.ProjectID) {
			out = append(out, projectSource(p))
		}
	}
	slices.SortFunc(out, func(a, b model.Source) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
