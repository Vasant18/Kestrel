package kube

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Permission is one operation Kestrel sends and the right it needs.
type Permission struct {
	Operation, Permission, For string
	Optional                   string // the flag that needs it, or ""
}

// operation is one entry of the allowlist. Every one of them is a GET.
type operation struct {
	name     string
	group    string // API group, "" for the core group
	version  string
	resource string // plural, as in the path
	url      string // a path that is not a resource; the fields above are then empty
	what     string
	optional string
	// metadata asks for names and labels only; an answer with values is refused.
	metadata bool
	// older is the operation for the version to ask when the cluster does not
	// serve this one.
	older string
}

const (
	gatewayGroup = "gateway.networking.k8s.io"
	rbacGroup    = "rbac.authorization.k8s.io"
	admitGroup   = "admissionregistration.k8s.io"

	// metadataList asks for objects without their contents. Nothing is added
	// after it: a server that can not answer this form must refuse.
	metadataList = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
	plainJSON    = "application/json"

	secretNamesFlag = "--secret-names"
)

var operations = []operation{
	{name: "version", url: "/version", what: "the version of the cluster"},
	{name: "issuer", url: "/.well-known/openid-configuration", what: "the issuer of service account tokens, for cloud identities"},

	{name: "namespaces", version: "v1", resource: "namespaces", what: "namespaces, and the id of the cluster"},
	{name: "nodes", version: "v1", resource: "nodes", what: "the machines workloads run on"},
	{name: "pods", version: "v1", resource: "pods", what: "what runs, with images and settings"},
	{name: "services", version: "v1", resource: "services", what: "what is reachable from outside"},
	{name: "serviceaccounts", version: "v1", resource: "serviceaccounts", what: "identities of workloads"},
	{name: "persistentvolumes", version: "v1", resource: "persistentvolumes", what: "volumes that are directories of a node"},
	{name: "secrets", version: "v1", resource: "secrets", what: "names of secrets; the right also allows reading their values", optional: secretNamesFlag, metadata: true},

	{name: "deployments", group: "apps", version: "v1", resource: "deployments", what: "workloads"},
	{name: "daemonsets", group: "apps", version: "v1", resource: "daemonsets", what: "workloads"},
	{name: "statefulsets", group: "apps", version: "v1", resource: "statefulsets", what: "workloads"},
	{name: "replicasets", group: "apps", version: "v1", resource: "replicasets", what: "which deployment owns a pod"},
	{name: "jobs", group: "batch", version: "v1", resource: "jobs", what: "workloads"},
	{name: "cronjobs", group: "batch", version: "v1", resource: "cronjobs", what: "workloads"},

	{name: "ingresses", group: "networking.k8s.io", version: "v1", resource: "ingresses", what: "what is reachable from outside"},
	{name: "networkpolicies", group: "networking.k8s.io", version: "v1", resource: "networkpolicies", what: "limits on traffic inside the cluster"},
	{name: "endpointslices", group: "discovery.k8s.io", version: "v1", resource: "endpointslices", what: "pods behind services without a selector"},

	{name: "gateways", group: gatewayGroup, version: "v1", resource: "gateways", what: "what is reachable from outside", older: "gateways-v1beta1"},
	{name: "gateways-v1beta1", group: gatewayGroup, version: "v1beta1", resource: "gateways", what: "what is reachable from outside, on a cluster that serves it at v1beta1"},
	{name: "httproutes", group: gatewayGroup, version: "v1", resource: "httproutes", what: "where gateways send traffic", older: "httproutes-v1beta1"},
	{name: "httproutes-v1beta1", group: gatewayGroup, version: "v1beta1", resource: "httproutes", what: "where gateways send traffic, on a cluster that serves it at v1beta1"},
	{name: "grpcroutes", group: gatewayGroup, version: "v1", resource: "grpcroutes", what: "where gateways send traffic", older: "grpcroutes-v1alpha2"},
	{name: "grpcroutes-v1alpha2", group: gatewayGroup, version: "v1alpha2", resource: "grpcroutes", what: "where gateways send traffic, on a cluster that serves it at v1alpha2"},
	{name: "tlsroutes", group: gatewayGroup, version: "v1", resource: "tlsroutes", what: "where gateways send traffic", older: "tlsroutes-v1alpha3"},
	{name: "tlsroutes-v1alpha3", group: gatewayGroup, version: "v1alpha3", resource: "tlsroutes", what: "where gateways send traffic, on a cluster that serves it at v1alpha3", older: "tlsroutes-v1alpha2"},
	{name: "tlsroutes-v1alpha2", group: gatewayGroup, version: "v1alpha2", resource: "tlsroutes", what: "where gateways send traffic, on a cluster that serves it at v1alpha2"},
	{name: "tcproutes", group: gatewayGroup, version: "v1", resource: "tcproutes", what: "where gateways send traffic", older: "tcproutes-v1alpha2"},
	{name: "tcproutes-v1alpha2", group: gatewayGroup, version: "v1alpha2", resource: "tcproutes", what: "where gateways send traffic, on a cluster that serves it at v1alpha2"},
	{name: "udproutes", group: gatewayGroup, version: "v1", resource: "udproutes", what: "where gateways send traffic", older: "udproutes-v1alpha2"},
	{name: "udproutes-v1alpha2", group: gatewayGroup, version: "v1alpha2", resource: "udproutes", what: "where gateways send traffic, on a cluster that serves it at v1alpha2"},
	{name: "referencegrants", group: gatewayGroup, version: "v1", resource: "referencegrants", what: "routes that cross namespaces", older: "referencegrants-v1beta1"},
	{name: "referencegrants-v1beta1", group: gatewayGroup, version: "v1beta1", resource: "referencegrants", what: "routes that cross namespaces, on a cluster that serves it at v1beta1", older: "referencegrants-v1alpha2"},
	{name: "referencegrants-v1alpha2", group: gatewayGroup, version: "v1alpha2", resource: "referencegrants", what: "routes that cross namespaces, on a cluster that serves it at v1alpha2"},

	{name: "roles", group: rbacGroup, version: "v1", resource: "roles", what: "access control"},
	{name: "rolebindings", group: rbacGroup, version: "v1", resource: "rolebindings", what: "access control"},
	{name: "clusterroles", group: rbacGroup, version: "v1", resource: "clusterroles", what: "access control"},
	{name: "clusterrolebindings", group: rbacGroup, version: "v1", resource: "clusterrolebindings", what: "access control"},

	{name: "validatingwebhooks", group: admitGroup, version: "v1", resource: "validatingwebhookconfigurations", what: "whether anything can refuse a pod"},
	{name: "admissionpolicies", group: admitGroup, version: "v1", resource: "validatingadmissionpolicies", what: "whether anything can refuse a pod", older: "admissionpolicies-v1beta1"},
	{name: "admissionpolicies-v1beta1", group: admitGroup, version: "v1beta1", resource: "validatingadmissionpolicies", what: "whether anything can refuse a pod, on a cluster that serves it at v1beta1"},
	{name: "admissionbindings", group: admitGroup, version: "v1", resource: "validatingadmissionpolicybindings", what: "whether anything can refuse a pod", older: "admissionbindings-v1beta1"},
	{name: "admissionbindings-v1beta1", group: admitGroup, version: "v1beta1", resource: "validatingadmissionpolicybindings", what: "whether anything can refuse a pod, on a cluster that serves it at v1beta1"},
}

func findOperation(name string) (operation, bool) {
	i := slices.IndexFunc(operations, func(o operation) bool { return o.name == name })
	if i < 0 {
		return operation{}, false
	}
	return operations[i], true
}

func (o operation) path() string {
	switch {
	case o.url != "":
		return o.url
	case o.group == "":
		return "/api/" + o.version + "/" + o.resource
	}
	return "/apis/" + o.group + "/" + o.version + "/" + o.resource
}

func (o operation) accept() string {
	if o.metadata {
		return metadataList
	}
	return plainJSON
}

// gate lets a request through only when it is a GET of a listed path on the API
// server that was signed in to. Secrets go out only when their names were asked
// for, and only in the form that has no values.
func gate(base *url.URL, secretNames bool) func(string, *http.Request) error {
	scheme, host, prefix := base.Scheme, base.Host, strings.TrimSuffix(base.EscapedPath(), "/")
	return func(name string, r *http.Request) error {
		o, ok := findOperation(name)
		if !ok {
			return fmt.Errorf("%q is not on the list of operations", name)
		}
		switch {
		case r.Method != http.MethodGet:
			return errors.New("only GET is allowed")
		case r.Body != nil && r.Body != http.NoBody:
			return errors.New("a read has no body")
		case r.URL.Scheme != scheme || r.URL.Host != host || r.URL.User != nil:
			return errors.New("the address is not the API server")
		case r.Host != "" && r.Host != host:
			return errors.New("the Host header is not the API server")
		case r.URL.EscapedPath() != prefix+o.path():
			return errors.New("the path is not that of the operation")
		}
		for key := range r.URL.Query() {
			if o.url != "" || key != "limit" && key != "continue" {
				return fmt.Errorf("the query parameter %.40q is not allowed", key)
			}
		}
		if o.optional == secretNamesFlag && !secretNames {
			return errors.New("secrets are listed only with " + secretNamesFlag)
		}
		if got := r.Header.Values("Accept"); len(got) != 1 || got[0] != o.accept() {
			return errors.New("the Accept header is not that of the operation")
		}
		return nil
	}
}

func (o operation) permission() string {
	switch {
	case o.url != "":
		return "get " + o.url
	case o.group == "":
		return "list " + o.resource
	}
	return "list " + o.resource + "." + o.group
}

// Permissions lists what a scan sends.
func Permissions() []Permission {
	out := make([]Permission, len(operations))
	for i, o := range operations {
		out[i] = Permission{Operation: o.name, Permission: o.permission(), For: o.what, Optional: o.optional}
	}
	return out
}

// Role is the smallest ClusterRole a scan needs, made from the allowlist.
func Role() string {
	var groups, urls []string
	resources := map[string][]string{}
	granted := map[string]bool{} // a role names a resource, not its versions
	var optional []operation
	for _, o := range operations {
		switch {
		case o.optional != "":
			optional = append(optional, o)
		case o.url != "":
			urls = append(urls, o.url)
		case !granted[o.group+"/"+o.resource]:
			granted[o.group+"/"+o.resource] = true
			if _, seen := resources[o.group]; !seen {
				groups = append(groups, o.group)
			}
			resources[o.group] = append(resources[o.group], o.resource)
		}
	}
	var b strings.Builder
	b.WriteString("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: kestrel-read\nrules:\n")
	for _, g := range groups {
		fmt.Fprintf(&b, "  - apiGroups: [%q]\n    resources: [%s]\n    verbs: [list]\n", g, strings.Join(resources[g], ", "))
	}
	quoted := make([]string, len(urls))
	for i, u := range urls {
		quoted[i] = fmt.Sprintf("%q", u)
	}
	fmt.Fprintf(&b, "  - nonResourceURLs: [%s]\n    verbs: [get]\n", strings.Join(quoted, ", "))
	for _, o := range optional {
		fmt.Fprintf(&b, "  # Only for %s. The right to list %s is also the right to read their values.\n", o.optional, o.resource)
		fmt.Fprintf(&b, "  # - apiGroups: [%q]\n  #   resources: [%s]\n  #   verbs: [list]\n", o.group, o.resource)
	}
	return b.String()
}
