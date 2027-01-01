package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	atOnce     = 8
	maxName    = 256
	maxDetails = 5_000 // resources of one kind whose own settings are asked for
)

// scan is one reading of the project. What is read in parallel goes into inv,
// one field for one reader; the graph is then built from one goroutine.
type scan struct {
	*Collector
	gaps    fetch.Gaps
	b       *model.Builder
	id      string // project id
	account string // node id of the project
	inv     inventory
	targets []target
	facts   computeFacts
}

type inventory struct {
	policies policies
	compute  computeInventory
	lb       lbInventory
	storage  storageInventory
	buckets  []bucket
	data     dataInventory
	clusters []cluster
	run      runInventory
	registry []repository
	secrets  []secret
	keys     []cryptoKey
	pubsub   pubsubInventory
	iam      iamInventory
	logging  loggingInventory
	ai       aiInventory
}

// Scan reads the project. When not one operation was answered there is no
// scan: an empty one would take the place of the last good one.
func (c *Collector) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	before := c.c.reads.Load()
	s := &scan{Collector: c, gaps: fetch.Gaps{Prefix: "gcp"}, b: model.NewBuilder(), id: c.project.ProjectID}
	s.account = model.ResourceID(model.NodeAccount, model.SourceGCP, "//cloudresourcemanager.googleapis.com/projects/"+s.id)

	fetch.Each(ctx, atOnce, []func(context.Context){
		s.readPolicies, s.readCompute, s.readLoadBalancers, s.readDisks, s.readBuckets, s.readData,
		s.readClusters, s.readServerless, s.readRegistries, s.readSecrets, s.readKeys, s.readPubSub,
		s.readIAM, s.readLogging, s.readAI,
	}, func(ctx context.Context, read func(context.Context)) { read(ctx) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.c.reads.Load() == before {
		err := fmt.Errorf("gcp: the login can read nothing in project %s", s.id)
		if w := s.gaps.Warnings(); len(w) > 0 {
			err = fmt.Errorf("%w (%d failures, among them %s)", err, len(w), strings.TrimPrefix(w[len(w)-1], "gcp: "))
		}
		return nil, err
	}
	// Firewall rules of a shared network are in another project.
	s.readHostNetworks(ctx)

	s.addProject()
	s.addNetworks()
	s.addInstances()
	s.addDisks()
	s.addData()
	s.addClusters()
	s.addServerless()
	s.addLoadBalancers()
	s.addServices()
	s.addIAM()
	s.addAI()
	s.addBuckets(ctx)
	s.addAccess(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.b.Scan(c.Source(), at, s.gaps.Warnings()), nil
}

// miss records what could not be read. A service that is not turned on has
// nothing to read, which is not a gap.
func (s *scan) miss(what, things, name string, err error) {
	if err == nil || fetch.KindOf(err) == fetch.Off {
		return
	}
	if fetch.CodeOf(err) == codeQuotaDisabled {
		s.gaps.Say("%s: the API is not turned on in the quota project, so it was not read", what)
		return
	}
	s.gaps.Add(what, things, model.Short(name, maxName), err)
}

// answered reports whether a list says what there is. A service that is not
// turned on has nothing.
func answered(err error) bool { return err == nil || fetch.KindOf(err) == fetch.Off }

// add puts a resource of the project in the graph and returns its id.
func (s *scan) add(t model.NodeType, native, label, nativeType, region string, props map[string]any) string {
	id := model.ResourceID(t, model.SourceGCP, native)
	if props == nil {
		props = map[string]any{}
	}
	props[model.PropProvider] = model.SourceGCP
	props[model.PropAccount] = s.id
	props[model.PropNativeType] = nativeType
	if region != "" {
		props[model.PropRegion] = model.Short(region, 64)
	}
	old, known := s.b.Node(id)
	named := known && model.Bool(old.Properties, model.PropStub)
	s.b.Add(model.Node{ID: id, Type: t, Label: model.Short(label, maxName), Properties: props})
	if !known || named {
		s.b.Link(s.account, model.EdgeContains, id, nil)
	}
	return id
}

// expose draws the edge from the internet to a node and says why.
func (s *scan) expose(id string, ports []string, reason string, cond string) {
	s.b.Add(model.Node{ID: model.InternetID, Type: model.NodeInternet, Label: model.InternetLabel})
	s.b.Set(id, model.PropExposed, true)
	s.b.Set(id, model.PropExposureReason, model.Short(reason, 600))
	edge := map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet}
	conditionalOn(edge, cond)
	s.b.Link(model.InternetID, model.EdgeExposes, id, edge)
}

func (s *scan) notExposed(id, reason string) {
	s.b.Set(id, model.PropExposed, false)
	s.b.Set(id, model.PropExposureReason, model.Short(reason, 600))
}

func conditionalOn(edge map[string]any, cond string) {
	if cond != "" {
		edge[model.PropConditional] = true
		edge[model.PropCondition] = cond
	}
}

func tags(labels map[string]string) []string {
	out := []string{}
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		if len(out) == 64 {
			break
		}
		out = append(out, model.Short(k+"="+labels[k], maxName))
	}
	return out
}

// created sets created_at when the time can be read.
func created(props map[string]any, text string) {
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		props[model.PropCreatedAt] = model.FormatTime(t)
	}
}

// last is the part of a name or a URL after the last slash.
func last(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

// after returns the segment that follows one of the given name, as in
// ".../locations/europe-west1/...".
func after(s, name string) string {
	parts := strings.Split(s, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == name {
			return parts[i+1]
		}
	}
	return ""
}

// escaped makes a resource name of an answer into a path. A name with a part
// that could lead elsewhere gives "", which no operation allows.
func escaped(name string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			return ""
		}
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// policyOf asks for a resource's own policy with GET.
func (s *scan) policyOf(ctx context.Context, op, host, path string) (*policy, error) {
	var p policy
	err := s.c.getJSON(ctx, op, host, path, url.Values{"options.requestedPolicyVersion": {"3"}}, &p)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// resource keeps a policy for the access evaluation.
func (s *scan) resource(id, kind string, p *policy) {
	s.targets = append(s.targets, target{node: id, kind: kind, policy: p})
}

// detail asks for something of each item, a few at a time, for at most
// maxDetails of them.
func detail[T any](ctx context.Context, s *scan, what string, items []T, read func(context.Context, T)) {
	if len(items) > maxDetails {
		s.gaps.Say("only the first %d of %d %s were looked into", maxDetails, len(items), what)
		items = items[:maxDetails]
	}
	fetch.Each(ctx, atOnce, items, read)
}

// ptrs gives the address of every item, for filling details in.
func ptrs[T any](items []T) []*T {
	out := make([]*T, len(items))
	for i := range items {
		out[i] = &items[i]
	}
	return out
}

var locationName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

// Locations of an API that lists them.
func (s *scan) locations(ctx context.Context, op, host, path string) ([]string, error) {
	found, err := list[struct {
		ID string `json:"locationId"`
	}](ctx, s.c, op, host, path, nil, "locations")
	var out []string
	for _, l := range found {
		if locationName.MatchString(l.ID) {
			out = append(out, l.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), err
}

// aggregated reads a Compute list over all zones and regions. field is what the
// items of a scope are under.
func aggregated[T any](ctx context.Context, s *scan, op, project, path, field string) ([]T, error) {
	var out []T
	unreachable := map[string]bool{}
	err := pages(ctx, s.c, op, computeHost, computeBase(project)+path, url.Values{"returnPartialSuccess": {"true"}},
		func(page map[string]json.RawMessage) error {
			if raw, ok := page["unreachables"]; ok {
				var names []string
				if err := decode(op, raw, &names); err != nil {
					return err
				}
				for _, n := range names {
					unreachable[model.Short(n, 100)] = true
				}
			}
			var scopes map[string]map[string]json.RawMessage
			if raw, ok := page["items"]; ok {
				if err := decode(op, raw, &scopes); err != nil {
					return err
				}
			}
			for _, name := range slices.Sorted(maps.Keys(scopes)) {
				if raw, ok := scopes[name]["warning"]; ok {
					var w struct {
						Code string `json:"code"`
					}
					if json.Unmarshal(raw, &w) == nil && w.Code == "UNREACHABLE" {
						unreachable[model.Short(name, 100)] = true
					}
				}
				var items []T
				if raw, ok := scopes[name][field]; ok {
					if err := decode(op, raw, &items); err != nil {
						return err
					}
				}
				out = append(out, items...)
			}
			return nil
		})
	if len(unreachable) > 0 {
		s.gaps.Say("%s could not reach %s", op, strings.Join(slices.Sorted(maps.Keys(unreachable)), ", "))
	}
	return out, err
}

const computeHost = "compute.googleapis.com"

func computeBase(project string) string {
	return fmt.Sprintf("/compute/v1/projects/%s", url.PathEscape(project))
}

// computePath turns the URL Compute gives for a resource into
// "projects/…/…/name".
func computePath(link string) string {
	if _, rest, ok := strings.Cut(link, "/compute/v1/"); ok {
		return rest
	}
	if _, rest, ok := strings.Cut(link, "/compute/beta/"); ok {
		return rest
	}
	return strings.TrimPrefix(link, "//compute.googleapis.com/")
}

func computeName(path string) string { return "//compute.googleapis.com/" + computePath(path) }
