package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/Vasant18/Kestrel/internal/aws"
	"github.com/Vasant18/Kestrel/internal/azure"
	"github.com/Vasant18/Kestrel/internal/collector"
	"github.com/Vasant18/Kestrel/internal/gcp"
	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
)

// account is one account, subscription, project or cluster that is signed in to.
type account interface {
	model.Collector
	Source() model.Source
	Credential() string // which one is used, never its value
}

// logged is an account whose audit log can be asked for.
type logged interface {
	account
	Events(ctx context.Context, since time.Time) ([]model.ActivityEvent, []string, error)
}

// unreadable stands for an account that could not be opened, so that the others
// are still scanned.
type unreadable struct {
	account
	err error
}

func (u unreadable) Scan(context.Context) (*model.Scan, error) { return nil, u.err }

// signIn finds the login of a provider. Nothing is looked for before it is called.
type signIn func(ctx context.Context) ([]account, error)

type permission struct{ operation, permission, use, optional string }

type provider struct {
	name, what string
	// add adds the flags to sign in with. A scan has more of them than a watch.
	add         func(a app, fs *flag.FlagSet, scanning bool) signIn
	disks       bool // copies of the disks can be read
	role        func() string
	permissions func() []permission
}

var providers = []provider{
	{
		name: "kubernetes", what: "a cluster", add: kubernetes, role: kube.Role,
		permissions: func() []permission {
			return each(kube.Permissions(), func(p kube.Permission) permission {
				return permission{p.Operation, p.Permission, p.For, p.Optional}
			})
		},
	},
	{
		name: "aws", what: "an AWS account", add: awsCloud, disks: true, role: aws.Role,
		permissions: func() []permission {
			return each(aws.Permissions(), func(p aws.Permission) permission {
				return permission{p.Operation, p.Permission, p.For, p.Optional}
			})
		},
	},
	{
		name: "azure", what: "an Azure subscription, or all of them", add: azureCloud, role: azure.Role,
		permissions: func() []permission {
			return each(azure.Permissions(), func(p azure.Permission) permission {
				return permission{p.Operation, p.Permission, p.For, p.Optional}
			})
		},
	},
	{
		name: "gcp", what: "a Google Cloud project, or all of them", add: googleCloud, role: gcp.Role,
		permissions: func() []permission {
			return each(gcp.Permissions(), func(p gcp.Permission) permission {
				return permission{p.Operation, p.Permission, p.For, p.Optional}
			})
		},
	},
}

func each[T any](in []T, f func(T) permission) []permission {
	out := make([]permission, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

// source makes a source of scan out of a provider.
func (p provider) source() source {
	return source{name: p.name, what: p.what, add: func(a app, fs *flag.FlagSet) opener {
		open := p.add(a, fs, true)
		trivy := addTrivyFlags(fs)
		disks := new(bool)
		if p.disks {
			disks = fs.Bool("scan-snapshots", false, "read the disk snapshots and images that exist already, to find vulnerabilities on machines")
		}
		return func(ctx context.Context, _ string) ([]target, error) {
			accounts, err := open(ctx)
			if err != nil {
				return nil, err
			}
			a.sayTrivy(trivy)
			o := trivy.options()
			o.Snapshots = *disks
			if f := fs.Lookup("profile"); f != nil {
				o.AWSProfile = f.Value.String()
			}
			var targets []target
			for _, acc := range accounts {
				if u, ok := acc.(unreadable); ok {
					targets = append(targets, target{Collector: u})
					continue
				}
				targets = append(targets, target{
					Collector: collector.NewTrivy(acc, o),
					notes:     []string{"signed in with " + acc.Credential()},
				})
			}
			return targets, nil
		}
	}}
}

func providerSources() []source {
	out := make([]source, len(providers))
	for i, p := range providers {
		out[i] = p.source()
	}
	return out
}

func addSampleData(fs *flag.FlagSet, scanning bool) *bool {
	if !scanning {
		return new(bool)
	}
	return fs.Bool("sample-data", false, "read the start of some objects in each store to say what kind of data it holds")
}

func one[T account](c T, err error) ([]account, error) {
	if err != nil {
		return nil, err
	}
	return []account{c}, nil
}

// every opens each of the listed accounts.
func every[T account](found []model.Source, err error, open func(id string) (T, error)) ([]account, error) {
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, errors.New("the login works but can see nothing to scan")
	}
	var out []account
	for _, s := range found {
		c, err := open(s.ID)
		if err != nil {
			out = append(out, unreadable{err: fmt.Errorf("%s: %w", s.Label, err)})
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func kubernetes(a app, fs *flag.FlagSet, scanning bool) signIn {
	o := kube.Options{Getenv: a.getenv, Home: a.home, Endpoint: a.endpoint, Run: a.exec}
	fs.StringVar(&o.Kubeconfig, "kubeconfig", "", "kubeconfig file (default KUBECONFIG, the account of this pod, then ~/.kube/config)")
	fs.StringVar(&o.Context, "context", "", "context of the kubeconfig (default the current one)")
	if scanning {
		fs.BoolVar(&o.SecretNames, "secret-names", false, "list the names of secrets; the right to do that is the right to read them too")
	}
	return func(ctx context.Context) ([]account, error) { return one(kube.New(ctx, o)) }
}

func awsCloud(a app, fs *flag.FlagSet, scanning bool) signIn {
	o := aws.Options{Getenv: a.getenv, Home: a.home, Endpoint: a.endpoint, Run: a.exec}
	fs.StringVar(&o.Profile, "profile", "", "profile of the AWS CLI (default AWS_PROFILE; keys in the environment come first)")
	fs.StringVar(&o.AssumeRole, "assume-role", "", "ARN of a role to take on first")
	fs.Var((*list)(&o.Regions), "region", "region to read; may be repeated (default every region that is on)")
	sample := addSampleData(fs, scanning)
	return func(ctx context.Context) ([]account, error) {
		o.SampleData = *sample
		return one(aws.New(ctx, o))
	}
}

func azureCloud(a app, fs *flag.FlagSet, scanning bool) signIn {
	o := azure.Options{Getenv: a.getenv, Home: a.home, Endpoint: a.endpoint, Run: a.exec}
	fs.StringVar(&o.Subscription, "subscription", "", "subscription id (default AZURE_SUBSCRIPTION_ID, then the one of the Azure CLI)")
	fs.StringVar(&o.Cloud, "cloud", "", "AzureCloud, AzureUSGovernment or AzureChinaCloud (default AZURE_CLOUD, then the first)")
	fs.BoolVar(&o.ManagedIdentity, "managed-identity", false, "sign in with the managed identity of this machine")
	sample := addSampleData(fs, scanning)
	all := new(bool)
	if scanning {
		all = fs.Bool("all-subscriptions", false, "scan every subscription the login can see")
	}
	return func(ctx context.Context) ([]account, error) {
		o.SampleData = *sample
		if !*all {
			return one(azure.New(ctx, o))
		}
		if o.Subscription != "" {
			return nil, errors.New("give either --subscription or --all-subscriptions")
		}
		found, err := azure.Subscriptions(ctx, o)
		return every(found, err, func(id string) (*azure.Collector, error) {
			o := o
			o.Subscription = id
			return azure.New(ctx, o)
		})
	}
}

func googleCloud(a app, fs *flag.FlagSet, scanning bool) signIn {
	o := gcp.Options{Getenv: a.getenv, Home: a.home, Endpoint: a.endpoint, Run: a.exec}
	fs.StringVar(&o.Project, "project", "", "project id (default GOOGLE_CLOUD_PROJECT, then the one of the credential)")
	sample := addSampleData(fs, scanning)
	all := new(bool)
	if scanning {
		all = fs.Bool("all-projects", false, "scan every project the login can see")
	}
	return func(ctx context.Context) ([]account, error) {
		o.SampleData = *sample
		if !*all {
			return one(gcp.New(ctx, o))
		}
		if o.Project != "" {
			return nil, errors.New("give either --project or --all-projects")
		}
		found, err := gcp.Projects(ctx, o)
		return every(found, err, func(id string) (*gcp.Collector, error) {
			o := o
			o.Project = id
			return gcp.New(ctx, o)
		})
	}
}
