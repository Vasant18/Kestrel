package kube

import (
	"cmp"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The annotations of a service account that name a cloud identity.
var cloudAnnotations = []string{
	"eks.amazonaws.com/role-arn", "azure.workload.identity/client-id", "iam.gke.io/gcp-service-account",
}

// account is one service account.
type account struct {
	namespace, name, id string
	automount           *bool
	cloud               string // the cloud identity it names
	used                int    // workloads that hold it
	holders             []*scanned
}

func (s *scanner) accountID(namespace, name string) string {
	return model.ResourceID(model.NodeIdentity, model.SourceKubernetes, s.cluster+"/"+namespace+"/serviceaccount/"+name)
}

func (s *scanner) accountProps(namespace, name string) map[string]any {
	props := s.props("ServiceAccount")
	props[model.PropIdentityKind] = model.IdentityServiceAccount
	props[model.PropKubeNamespace] = namespace
	props[model.PropKubeSystem] = namespace == "kube-system"
	props[model.PropKubeDefaultAccount] = name == "default"
	// A service account lives in this cluster and has no password.
	props[model.PropExternal] = false
	props[model.PropConsoleAccess] = false
	return props
}

// subjects are the names a cloud can know a service account by.
func (s *scanner) subjects(namespace, name string) []string {
	subject := " " + accountUserPrefix + namespace + ":" + name
	var out []string
	if i := issuer(s.l.issuer); i != "" {
		out = append(out, i+subject)
	}
	if host := s.endpoint(); host != "" {
		out = append(out, "endpoint:"+host+subject) // EKS Pod Identity
	}
	if project := s.googleProject(); project != "" {
		out = append(out, project+".svc.id.goog"+subject)
	}
	return out
}

func (s *scanner) readAccounts() {
	for _, a := range s.l.serviceAccounts {
		m := a.Metadata
		item := &account{namespace: m.Namespace, name: m.Name, id: s.accountID(m.Namespace, m.Name), automount: a.Automount}
		for _, key := range cloudAnnotations {
			item.cloud = cmp.Or(item.cloud, model.Short(m.Annotations[key], 500))
		}
		props := s.accountProps(m.Namespace, m.Name)
		if item.cloud != "" {
			props[model.PropCloudIdentity] = item.cloud
		}
		if subjects := s.subjects(m.Namespace, m.Name); len(subjects) > 0 {
			props[model.PropOIDCSubjects] = subjects
		}
		s.accounts[m.Namespace+"/"+m.Name] = item
		s.b.Add(model.Node{ID: item.id, Type: model.NodeIdentity, Label: m.Namespace + "/" + m.Name, Properties: props})
		s.b.Link(s.namespaceNode(m.Namespace), model.EdgeContains, item.id, nil)
	}
}

// account returns a service account a workload names, also when the list of
// them does not hold it.
func (s *scanner) account(namespace, name string) *account {
	if a, ok := s.accounts[namespace+"/"+name]; ok {
		return a
	}
	a := &account{namespace: namespace, name: name, id: s.accountID(namespace, name)}
	s.accounts[namespace+"/"+name] = a
	props := s.accountProps(namespace, name)
	props[model.PropStub] = true
	s.b.Add(model.Node{ID: a.id, Type: model.NodeIdentity, Label: namespace + "/" + name, Properties: props})
	return a
}

func (s *scanner) anyCloudIdentity() bool {
	for _, a := range s.accounts {
		if a.cloud != "" {
			return true
		}
	}
	return false
}
