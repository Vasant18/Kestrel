package kube

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxKubeconfig  = 1 << 20
	maxKubeconfigs = 16
	maxCredential  = 1 << 20 // a certificate, a key or a token
)

type kubeconfig struct {
	Current  string `yaml:"current-context"`
	Clusters []struct {
		Name    string      `yaml:"name"`
		Cluster kubeCluster `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string   `yaml:"name"`
		User kubeUser `yaml:"user"`
	} `yaml:"users"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
}

type kubeCluster struct {
	Server     string `yaml:"server"`
	ServerName string `yaml:"tls-server-name"`
	Insecure   bool   `yaml:"insecure-skip-tls-verify"`
	CAFile     string `yaml:"certificate-authority"`
	CAData     string `yaml:"certificate-authority-data"`
	ProxyURL   string `yaml:"proxy-url"`

	dir string // of the file it was in, for relative paths
}

type kubeUser struct {
	CertFile  string        `yaml:"client-certificate"`
	CertData  string        `yaml:"client-certificate-data"`
	KeyFile   string        `yaml:"client-key"`
	KeyData   string        `yaml:"client-key-data"`
	Token     string        `yaml:"token"`
	TokenFile string        `yaml:"tokenFile"`
	As        string        `yaml:"as"`
	AsGroups  []string      `yaml:"as-groups"`
	Username  string        `yaml:"username"`
	Provider  *struct{}     `yaml:"auth-provider"`
	Exec      *execSettings `yaml:"exec"`

	dir string
}

type execSettings struct {
	Command    string   `yaml:"command"`
	Args       []string `yaml:"args"`
	APIVersion string   `yaml:"apiVersion"`
	Env        []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
	Interactive string `yaml:"interactiveMode"`
}

// selected is the cluster and user of one context.
type selected struct {
	context string
	cluster kubeCluster
	user    kubeUser
}

// readKubeconfig reads the files and picks one context. As with kubectl, the
// first file to name something wins.
func readKubeconfig(files []string, wanted string) (selected, error) {
	var (
		out      selected
		current  string
		clusters = map[string]kubeCluster{}
		users    = map[string]kubeUser{}
		contexts = map[string][2]string{}
		read     int
	)
	if len(files) > maxKubeconfigs {
		return out, fmt.Errorf("more than %d kubeconfig files are named", maxKubeconfigs)
	}
	for _, file := range files {
		if file == "" {
			continue
		}
		config, err := parseKubeconfig(file)
		if errors.Is(err, os.ErrNotExist) && len(files) > 1 {
			continue
		}
		if err != nil {
			return out, err
		}
		read++
		dir := filepath.Dir(file)
		if current == "" {
			current = config.Current
		}
		for _, c := range config.Clusters {
			if _, ok := clusters[c.Name]; !ok {
				c.Cluster.dir = dir
				clusters[c.Name] = c.Cluster
			}
		}
		for _, u := range config.Users {
			if _, ok := users[u.Name]; !ok {
				u.User.dir = dir
				users[u.Name] = u.User
			}
		}
		for _, c := range config.Contexts {
			if _, ok := contexts[c.Name]; !ok {
				contexts[c.Name] = [2]string{c.Context.Cluster, c.Context.User}
			}
		}
	}
	if read == 0 {
		return out, fmt.Errorf("no kubeconfig file: %w", os.ErrNotExist)
	}
	name := wanted
	if name == "" {
		name = current
	}
	if name == "" {
		return out, errors.New("the kubeconfig has no current context; name one with --context")
	}
	pair, ok := contexts[name]
	if !ok {
		return out, fmt.Errorf("the kubeconfig has no context %q", model.Short(name, 100))
	}
	out.context = name
	if out.cluster, ok = clusters[pair[0]]; !ok {
		return out, fmt.Errorf("the kubeconfig has no cluster %q", model.Short(pair[0], 100))
	}
	if out.user, ok = users[pair[1]]; !ok && pair[1] != "" {
		return out, fmt.Errorf("the kubeconfig has no user %q", model.Short(pair[1], 100))
	}
	return out, nil
}

func parseKubeconfig(file string) (*kubeconfig, error) {
	data, err := readBounded(file, maxKubeconfig)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	var out kubeconfig
	if err := yaml.Unmarshal(data, &out); err != nil {
		// The parser's message can quote the line, which may hold a token.
		return nil, fmt.Errorf("kubeconfig: %s is not valid YAML", model.Short(file, 200))
	}
	return &out, nil
}

// readBounded reads a regular file of at most limit bytes. A device or a pipe
// named in a kubeconfig is refused, so that it can not block or fill memory.
func readBounded(file string, limit int64) ([]byte, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", model.Short(file, 200))
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", model.Short(file, 200), limit)
	}
	return data, nil
}

// pemData returns what a pair of "-data" and file settings holds, or nil when
// neither is set. The data wins, as with kubectl.
func pemData(encoded, file, dir string) ([]byte, error) {
	if encoded != "" {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, errors.New("kubeconfig: a -data setting is not base64")
		}
		return data, nil
	}
	if file == "" {
		return nil, nil
	}
	data, err := readBounded(resolve(file, dir), maxCredential)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	return data, nil
}

// resolve makes a path of a kubeconfig absolute: it is relative to that file.
func resolve(file, dir string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(dir, file)
}
