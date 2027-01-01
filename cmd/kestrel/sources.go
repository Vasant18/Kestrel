package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/Vasant18/Kestrel/internal/collector"
	"github.com/Vasant18/Kestrel/internal/dockerapi"
)

// sources are what scan can read. The first one is used when none is named.
var sources = append([]source{
	{name: "docker", what: "the containers of this machine", add: dockerSource},
	{name: "host", what: "the packages and settings of this machine", add: hostSource},
	{name: "image", operand: "REF", what: "one image, by name", add: imageSource},
	{name: "code", operand: "DIR", what: "the dependencies, configuration and secrets of a repository", add: codeSource},
}, providerSources()...)

type trivyFlags struct {
	path, registry *string
	skip           *bool
}

func addTrivyFlags(fs *flag.FlagSet) trivyFlags {
	return trivyFlags{
		path:     fs.String("trivy", "", "Trivy program (default trivy from PATH)"),
		skip:     fs.Bool("skip-cve", false, "do not look for vulnerabilities"),
		registry: fs.String("registry", "", "the registry that TRIVY_USERNAME, TRIVY_PASSWORD and TRIVY_REGISTRY_TOKEN are for"),
	}
}

func (t trivyFlags) options() collector.TrivyOptions {
	return collector.TrivyOptions{Path: *t.path, Skip: *t.skip, RegistryHost: *t.registry}
}

func (a app) sayTrivy(t trivyFlags) {
	if !*t.skip {
		fmt.Fprintln(a.stderr, "kestrel: scanning; the first run downloads Trivy's database and can take minutes")
	}
}

func dockerSource(a app, fs *flag.FlagSet) opener {
	trivy := addTrivyFlags(fs)
	host := fs.String("docker-host", "", dockerHostHelp)
	return func(context.Context, string) ([]target, error) {
		docker, err := dockerapi.New(*host)
		if err != nil {
			return nil, err
		}
		a.sayTrivy(trivy)
		o := trivy.options()
		o.DockerHost = *host
		c := collector.NewTrivy(collector.NewDocker(docker), o)
		return []target{{Collector: c, notes: []string{"read from " + docker.Host()}}}, nil
	}
}

func hostSource(a app, fs *flag.FlagSet) opener {
	trivy := addTrivyFlags(fs)
	root := fs.String("root", "", "where the file system of the machine is (default /)")
	return func(context.Context, string) ([]target, error) {
		c, err := collector.NewHost(collector.HostOptions{Root: *root, Trivy: trivy.options()})
		if err != nil {
			return nil, err
		}
		a.sayTrivy(trivy)
		return []target{{Collector: c}}, nil
	}
}

func imageSource(a app, fs *flag.FlagSet) opener {
	trivy := addTrivyFlags(fs)
	host := fs.String("docker-host", "", dockerHostHelp)
	return func(_ context.Context, ref string) ([]target, error) {
		o := trivy.options()
		o.DockerHost = *host
		c, err := collector.NewImage(ref, o)
		if err != nil {
			return nil, err
		}
		a.sayTrivy(trivy)
		return []target{{Collector: c}}, nil
	}
}

func codeSource(a app, fs *flag.FlagSet) opener {
	trivy := addTrivyFlags(fs)
	return func(_ context.Context, dir string) ([]target, error) {
		c, err := collector.NewCode(dir, trivy.options())
		if err != nil {
			return nil, err
		}
		a.sayTrivy(trivy)
		return []target{{Collector: c}}, nil
	}
}
