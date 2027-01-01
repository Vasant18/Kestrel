package gcp

// The project itself: where it sits, who may do what in it and above it, and
// its logs.

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const crmHost = "cloudresourcemanager.googleapis.com"

type policies struct {
	bindings []binding // of the project and everything above it
	audit    []auditConfig
	project  bool   // the project's own policy was read
	complete bool   // and those of every folder and the organisation
	domain   string // of the organisation, "" when not known
}

var parentName = regexp.MustCompile(`^(folders|organizations)/\d{1,24}$`)

var policyRequest = map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}

// readPolicies reads the project's policy and walks up. A failure here is a gap
// even when the API is off: without it nobody's rights are known.
func (s *scan) readPolicies(ctx context.Context) {
	p := &s.inv.policies
	take := func(found policy) {
		p.bindings = append(p.bindings, found.Bindings...)
		p.audit = append(p.audit, found.AuditConfigs...)
	}
	var own policy
	if err := s.c.postJSON(ctx, "projects.getIamPolicy", crmHost, "/v3/projects/"+escaped(s.id)+":getIamPolicy", nil, policyRequest, &own); err != nil {
		s.gaps.Add("resourcemanager.projects.getIamPolicy", "projects", s.id, err)
		return
	}
	take(own)
	p.project = true
	if s.unread != nil {
		s.gaps.Add("resourcemanager.projects.get", "projects", s.id, s.unread)
		s.gaps.Say("the folders and organisation above the project are not known, so rights inherited from them were not judged")
		return
	}
	p.complete = true
	seen := map[string]bool{}
	for parent := s.project.Parent; parent != ""; {
		if !parentName.MatchString(parent) || seen[parent] || len(seen) >= 12 {
			p.complete = false
			s.gaps.Say("the folders above the project could not be followed")
			return
		}
		seen[parent] = true
		kind, number, _ := strings.Cut(parent, "/")
		var found policy
		if err := s.c.postJSON(ctx, kind+".getIamPolicy", crmHost, "/v3/"+kind+"/"+number+":getIamPolicy", nil, policyRequest, &found); err != nil {
			p.complete = false
			s.gaps.Add("resourcemanager."+kind+".getIamPolicy (rights inherited from there were not judged)", kind, parent, err)
		} else {
			take(found)
		}
		if kind == "organizations" {
			p.domain = s.organizationDomain(ctx, number)
			return
		}
		var folder struct {
			Parent string `json:"parent"`
		}
		if err := s.c.getJSON(ctx, "folders.get", crmHost, "/v3/folders/"+number, nil, &folder); err != nil {
			p.complete = false
			s.gaps.Add("resourcemanager.folders.get (policies above it were not read)", "folders", parent, err)
			return
		}
		parent = folder.Parent
	}
}

// organizationDomain reads the primary domain, which is what an organisation
// of Google Workspace or Cloud Identity is called.
func (s *scan) organizationDomain(ctx context.Context, number string) string {
	var org struct {
		Name string `json:"displayName"`
	}
	if err := s.c.getJSON(ctx, "organizations.get", crmHost, "/v3/organizations/"+number, nil, &org); err != nil {
		s.gaps.Add("resourcemanager.organizations.get (which accounts are the company's own is not known)", "organizations", number, err)
		return ""
	}
	if name := strings.ToLower(org.Name); strings.Contains(name, ".") && domainName.MatchString(name) {
		return name
	}
	return ""
}

// addProject adds the node of the project.
func (s *scan) addProject() {
	props := map[string]any{
		model.PropProvider:   model.SourceGCP,
		model.PropAccount:    s.id,
		model.PropNativeType: "cloudresourcemanager.googleapis.com/Project",
	}
	if s.unread == nil {
		props[model.PropTags] = tags(s.project.Labels)
		created(props, s.project.CreateTime)
		if s.project.State != "" {
			props[model.PropStatus] = strings.ToLower(model.Short(s.project.State, 40))
		}
	}
	s.judgeBindings(props)
	s.judgeLogging(props)
	s.judgeProjectMetadata(props)
	s.b.Add(model.Node{ID: s.account, Type: model.NodeAccount, Label: s.Source().Label, Properties: props})
	// What the project's metadata holds reaches every instance. It is kept once,
	// on the project.
	workload.AddSecrets(s.b, s.account, s.account, metadataVariables(s.inv.compute.metadata))
}

// judgeBindings counts members that are a problem whatever they reach. A count
// of none is only sure when every policy was read.
func (s *scan) judgeBindings(props map[string]any) {
	p := &s.inv.policies
	if !p.project {
		return
	}
	consumers, actAs, basic := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, b := range p.bindings {
		for _, m := range b.Members {
			who, ok := parseMember(m, s.id, s.project.number())
			if !ok || who.kind == typeAgent {
				continue
			}
			if who.kind == typeUser && who.external {
				consumers[who.node] = true
			}
			person := who.kind == typeUser || who.kind == typeGroup || who.kind == typeDomain
			if person && (b.Role == "roles/iam.serviceAccountUser" || b.Role == "roles/iam.serviceAccountTokenCreator") {
				actAs[who.node] = true
			}
			if b.Role == roleOwner || b.Role == roleEditor {
				basic[who.node] = true
			}
		}
	}
	for property, found := range map[string]map[string]bool{
		model.PropGCPConsumerMembers: consumers, model.PropGCPActAsMembers: actAs, model.PropGCPBasicMembers: basic,
	} {
		if len(found) > 0 || p.complete {
			props[property] = len(found)
		}
	}
}

func (s *scan) judgeLogging(props map[string]any) {
	p := &s.inv.policies
	if p.project {
		read, write := false, false
		for _, a := range p.audit {
			if a.Service != "allServices" {
				continue
			}
			for _, l := range a.Logs {
				if len(l.Exempt) == 0 {
					read = read || l.Type == "DATA_READ"
					write = write || l.Type == "DATA_WRITE"
				}
			}
		}
		switch {
		case read && write:
			props[model.PropGCPDataAccessLogs] = true
		case p.complete:
			props[model.PropGCPDataAccessLogs] = false
		}
	}
	if l := &s.inv.logging; l.read {
		// Sinks of a folder or the organisation that take in this project are
		// not read, so a missing sink here is only known for the project itself.
		props[model.PropGCPSinkAll] = slices.ContainsFunc(l.sinks, func(k sink) bool {
			narrowed := false
			for _, x := range k.Exclusions {
				narrowed = narrowed || !x.Disabled
			}
			return !k.Disabled && k.Filter == "" && !narrowed
		})
	}
}

type sink struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
	Filter      string `json:"filter"`
	Disabled    bool   `json:"disabled"`
	Exclusions  []struct {
		Disabled bool `json:"disabled"`
	} `json:"exclusions"`
}

type loggingInventory struct {
	sinks []sink
	read  bool
}

func (s *scan) readLogging(ctx context.Context) {
	found, err := list[sink](ctx, s.c, "logging.sinks.list", "logging.googleapis.com", "/v2/projects/"+escaped(s.id)+"/sinks", nil, "sinks")
	// An API that is off does not say that there is no sink, so this is a gap.
	if fetch.KindOf(err) == fetch.Off {
		s.gaps.Add("logging.sinks.list", "projects", s.id, err)
	}
	s.miss("logging.sinks.list", "projects", s.id, err)
	s.inv.logging = loggingInventory{sinks: found, read: err == nil}
}
