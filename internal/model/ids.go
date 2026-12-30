package model

import (
	"path"
	"strings"
)

const InternetID = "internet"

const InternetLabel = "Internet"

func ContainerNodeID(id string) string { return "container:" + id }
func CVENodeID(id string) string       { return "cve:" + id }
func DataClassNodeID(class string) string {
	return "data:" + class
}

// RepositoryNodeID takes "host/owner/name"; see CleanRepository.
func RepositoryNodeID(repo string) string { return "repo:" + repo }

// HostPathNodeID names a path on one host. Paths of two hosts are two nodes.
func HostPathNodeID(host, p string) string { return "hostpath:" + host + ":" + p }

// SecretNodeID names a secret by where it was found: a variable of a container
// (its short id), or any other resource (its node id).
func SecretNodeID(resource, name string) string {
	return "secret:" + ShortID(resource) + ":" + name
}

// ImageNodeID takes a manifest digest, "sha256:...".
func ImageNodeID(digest string) string { return "image:" + digest }

// LocalImageNodeID is for an image known only by its configuration id.
func LocalImageNodeID(id string) string { return "image:id:" + id }

// ResourceID names a resource by the kind of its source and the id its provider
// gives it: "bucket:aws:arn:aws:s3:::logs".
func ResourceID(t NodeType, kind, native string) string {
	return strings.ToLower(string(t)) + ":" + kind + ":" + native
}

// ResourceKind returns the source kind in a ResourceID, or "" for the ids that
// any source may use.
func ResourceKind(id string) string {
	head, rest, _ := strings.Cut(id, ":")
	switch head {
	case InternetID, "cve", "data", "repo", "image", "hostpath", "secret":
		return ""
	case "container":
		return SourceDocker
	}
	kind, _, _ := strings.Cut(rest, ":")
	return kind
}

// ContainerIDFromNode returns the container id of a container node id, or "".
func ContainerIDFromNode(nodeID string) string {
	id, ok := strings.CutPrefix(nodeID, "container:")
	if !ok {
		return ""
	}
	return id
}

// ShortID shortens a container id, which is 64 hex digits. Anything else is
// returned as it is.
func ShortID(id string) string {
	if len(id) == 64 && strings.Trim(id, "0123456789abcdef") == "" {
		return id[:12]
	}
	return id
}

// CleanRepository turns the forms a Git remote is written in into
// "host/owner/name" in lower case, or "" when it is none of them. A user name or
// password in the address is dropped.
func CleanRepository(remote string) string {
	r := strings.TrimSpace(remote)
	if scheme, rest, ok := strings.Cut(r, "://"); ok {
		switch scheme {
		case "https", "http", "ssh", "git", "git+ssh":
		default:
			return ""
		}
		r = rest
	} else if host, p, ok := strings.Cut(r, ":"); ok && !strings.Contains(host, "/") {
		r = host + "/" + p // git@host:owner/name
	}
	r, _, _ = strings.Cut(r, "?")
	r, _, _ = strings.Cut(r, "#")
	host, p, ok := strings.Cut(r, "/")
	if !ok {
		return ""
	}
	host = host[strings.LastIndexByte(host, '@')+1:]
	host, _, _ = strings.Cut(host, ":")
	p = strings.TrimSuffix(strings.Trim(path.Clean("/"+p), "/"), ".git")
	if host == "" || p == "" || !strings.Contains(host, ".") || strings.ContainsAny(host+p, " \t\r\n@\\") {
		return ""
	}
	return strings.ToLower(host + "/" + p)
}
