package gcp

// Vertex AI endpoints and Workbench notebooks.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const (
	nativeEndpoint = "aiplatform.googleapis.com/Endpoint"
	nativeNotebook = "notebooks.googleapis.com/Instance"
)

type modelEndpoint struct {
	Name    string            `json:"name"`
	Display string            `json:"displayName"`
	Network string            `json:"network"`
	Private bool              `json:"enablePrivateServiceConnect"`
	Created string            `json:"createTime"`
	Labels  map[string]string `json:"labels"`
	Spec    *encryptionKey    `json:"encryptionSpec"`
}

type notebook struct {
	Name    string            `json:"name"`
	State   string            `json:"state"`
	Created string            `json:"createTime"`
	Labels  map[string]string `json:"labels"`
	NoProxy bool              `json:"disableProxyAccess"`
	Setup   *struct {
		Accounts []struct {
			Email string `json:"email"`
		} `json:"serviceAccounts"`
		NoPublicIP bool              `json:"disablePublicIp"`
		Metadata   map[string]string `json:"metadata"`
	} `json:"gceSetup"`

	policy *policy
}

type aiInventory struct {
	endpoints []modelEndpoint
	notebooks []notebook
}

func (s *scan) readAI(ctx context.Context) {
	var wg sync.WaitGroup
	project := escaped(s.id)
	wg.Go(func() {
		regions, err := s.locations(ctx, "aiplatform.locations.list", "aiplatform.googleapis.com", "/v1/projects/"+project+"/locations")
		s.miss("aiplatform.locations.list", "projects", s.id, err)
		// The region goes into the host name.
		regions = slices.DeleteFunc(regions, func(r string) bool { return !regionName.MatchString(r) })
		found := make([][]modelEndpoint, len(regions))
		order := make([]int, len(regions))
		for i := range order {
			order[i] = i
		}
		detail(ctx, s, "regions", order, func(ctx context.Context, i int) {
			items, err := list[modelEndpoint](ctx, s.c, "aiplatform.endpoints.list", regions[i]+"-aiplatform.googleapis.com",
				"/v1/projects/"+project+"/locations/"+regions[i]+"/endpoints", nil, "endpoints")
			s.miss("aiplatform.endpoints.list", "regions", regions[i], err)
			found[i] = items
		})
		s.inv.ai.endpoints = slices.Concat(found...)
	})
	wg.Go(func() {
		const op, host = "notebooks.instances.list", "notebooks.googleapis.com"
		var found []notebook
		err := pages(ctx, s.c, op, host, "/v2/projects/"+project+"/locations/-/instances", nil, func(page map[string]json.RawMessage) error {
			var items []notebook
			if raw, ok := page["instances"]; ok {
				if err := decode(op, raw, &items); err != nil {
					return err
				}
			}
			found = append(found, items...)
			return nil
		})
		s.miss("notebooks.instances.list", "projects", s.id, err)
		detail(ctx, s, "notebooks", ptrs(found), func(ctx context.Context, n *notebook) {
			p, err := s.policyOf(ctx, "notebooks.instances.getIamPolicy", host, "/v2/"+escaped(n.Name)+":getIamPolicy")
			s.miss("notebooks.instances.getIamPolicy", "notebooks", last(n.Name), err)
			n.policy = p
		})
		s.inv.ai.notebooks = found
	})
	wg.Wait()
}

func (s *scan) addAI() {
	for _, e := range s.inv.ai.endpoints {
		props := map[string]any{
			model.PropAISystem: true, model.PropEncrypted: true, model.PropTags: tags(e.Labels),
			model.PropCustomerKey:    e.Spec != nil && e.Spec.KMSKey != "",
			model.PropPublicEndpoint: e.Network == "" && !e.Private,
		}
		created(props, e.Created)
		label := e.Display
		if label == "" {
			label = last(e.Name)
		}
		s.add(model.NodeAIService, "//aiplatform.googleapis.com/"+e.Name, label, nativeEndpoint, after(e.Name, "locations"), props)
	}
	for i := range s.inv.ai.notebooks {
		n := &s.inv.ai.notebooks[i]
		props := map[string]any{
			model.PropAISystem: true, model.PropTags: tags(n.Labels), model.PropGCPProxyAccess: !n.NoProxy,
		}
		if n.Setup != nil {
			props[model.PropPublicEndpoint] = !n.Setup.NoPublicIP
		}
		if n.State != "" {
			props[model.PropStatus] = strings.ToLower(model.Short(n.State, 40))
		}
		if n.policy != nil {
			props[model.PropPublic] = anyone(n.policy)
		}
		created(props, n.Created)
		id := s.add(model.NodeAIService, "//notebooks.googleapis.com/"+n.Name, last(n.Name), nativeNotebook, after(n.Name, "locations"), props)
		if n.Setup == nil {
			continue
		}
		email := ""
		if len(n.Setup.Accounts) > 0 {
			email = n.Setup.Accounts[0].Email
		}
		s.runtimeAccount(id, email)
		var env []string
		for k, v := range n.Setup.Metadata {
			env = append(env, k+"="+v)
		}
		slices.Sort(env)
		workload.AddSecrets(s.b, id, id, env)
	}
}
