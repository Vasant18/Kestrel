// Package aws reads one AWS account: it signs in the way AWS tools do, sends the
// operations listed in ops.go and nothing else, and builds the graph from the
// answers.
package aws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// Options say what to scan and how to sign in.
type Options struct {
	Profile    string   // a profile of the AWS CLI
	AssumeRole string   // role ARN to take on first
	Regions    []string // all enabled regions when empty
	SampleData bool
	Getenv     func(string) string // nil: os.Getenv
	Home       string              // not read: the AWS CLI finds its own files
	Endpoint   string              // for emulators and tests: loopback URL that receives every request
	// nil: the real command, 30 s, output bounded
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Collector scans one account.
type Collector struct {
	client     *client
	account    string
	region     string // where the calls about the whole account go
	regions    []string
	sampleData bool
	credential string
	now        func() time.Time
	sleep      func(ctx context.Context, d time.Duration) error
}

// New signs in and finds out which account it is.
func New(ctx context.Context, o Options) (*Collector, error) {
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Run == nil {
		o.Run = runCommand
	}
	cl, err := newClient(o.Endpoint)
	if err != nil {
		return nil, err
	}
	for _, r := range o.Regions {
		if !regionName.MatchString(r) {
			return nil, fmt.Errorf("aws: %q is not the name of a region", model.Short(r, 40))
		}
	}
	var role []string
	if o.AssumeRole != "" {
		if role = roleARN.FindStringSubmatch(o.AssumeRole); role == nil {
			return nil, errors.New("aws: --assume-role needs the ARN of a role, arn:aws:iam::<account>:role/<name>")
		}
	}
	named := firstOf(o.Getenv("AWS_REGION"), o.Getenv("AWS_DEFAULT_REGION"))
	if len(o.Regions) > 0 {
		named = o.Regions[0]
	}
	if named != "" && !regionName.MatchString(named) {
		return nil, fmt.Errorf("aws: %q is not the name of a region", model.Short(named, 40))
	}
	region := named
	setRegion := func() {
		if region == "" {
			region = partitions["aws"].home
			if role != nil {
				region = partitions[role[1]].home
			}
		}
		cl.part = partitionOf(region)
	}
	setRegion()

	s := &signIn{client: cl, getenv: o.Getenv, run: o.Run, profile: o.Profile}
	cache, how, err := s.credentials(ctx)
	if err != nil {
		return nil, err
	}
	if named == "" && strings.Contains(how, "instance metadata") {
		region = s.instanceRegion(ctx)
		setRegion()
	}
	if role != nil {
		if role[1] != cl.part.name {
			region, cl.part = partitions[role[1]].home, partitions[role[1]]
		}
		cache = s.assume(cache, o.AssumeRole, region)
		how += ", then the role " + o.AssumeRole
	}
	cl.creds = cache

	c := &Collector{client: cl, region: region, regions: slices.Clone(o.Regions), sampleData: o.SampleData,
		credential: how, now: time.Now, sleep: sleepFor}
	var out struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
		ARN     string `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := cl.xml(ctx, request{op: "sts:GetCallerIdentity", region: region}, &out); err != nil {
		return nil, fmt.Errorf("aws: signing in with %s: %w", how, err)
	}
	if !accountID.MatchString(out.Account) {
		return nil, errors.New("aws: the caller identity names no account")
	}
	if arn := strings.SplitN(out.ARN, ":", 3); len(arn) == 3 {
		if p, ok := partitions[arn[1]]; ok {
			cl.part = p
		}
	}
	c.account = out.Account
	return c, nil
}

func sleepFor(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Source names the account.
func (c *Collector) Source() model.Source {
	return model.Source{Kind: model.SourceAWS, ID: c.account, Label: "AWS account " + c.account}
}

// Credential says which credential was used, never its value.
func (c *Collector) Credential() string { return model.Short(c.credential, 600) }
