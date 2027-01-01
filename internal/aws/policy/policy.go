// Package policy works out what AWS identities can reach. It takes policies in
// and gives edges and properties back, and sends no request.
//
// Policies are judged as AWS documents its evaluation, with what was read.
// Service control policies, resource control policies and session policies are
// not read, so an edge says that the access is possible, not that it is certain
// to work. An edge marked conditional also hangs on a condition that could not
// be judged.
package policy

import "github.com/Vasant18/Kestrel/internal/model"

// Identity is a user, a role, a group or the root user of the scanned account.
type Identity struct {
	Node     string // node id
	ARN      string
	Account  string
	Kind     string // one of the model.Identity values
	Policies []Document
	Boundary *Document
	Trust    *Document // of a role: who may assume it
	Unread   bool      // a policy of it could not be read, so what is missing is unknown
}

// Resource is a store, key or secret that has, or could have, a policy of its own.
type Resource struct {
	Node       string
	ARN        string
	Account    string
	Type       model.NodeType
	Policy     *Document // nil when it has none
	Unread     bool      // its policy could not be read
	ACLPublic  bool      // S3: an access control list lets everyone in
	BlockACL   bool      // S3: public access control lists are ignored
	BlockAll   bool      // S3: a public policy gives nobody outside the account access
	KeyForData string    // node id of the KMS key it is encrypted with, or ""
	// FunctionURL is the AuthType of a function's own web address, "NONE" or
	// "AWS_IAM" in any case, "" when the function has none, and nil when that
	// was not read. A policy statement for the address counts only with it.
	FunctionURL *string
}

// Input is everything that was read in one account.
type Input struct {
	Account    string
	Partition  string // aws, aws-cn, aws-us-gov
	Identities []Identity
	Resources  []Resource
}

// Result is what follows from the policies. Properties are by node id and leave
// out what could not be worked out. Nodes are stubs for identities outside the
// account, and for everyone.
type Result struct {
	Nodes      []model.Node
	Edges      []model.Edge
	Properties map[string]map[string]any
	Warnings   []string
}
