package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	pluginTimeout = 30 * time.Second
	maxPluginOut  = 1 << 20
	maxToken      = 64 << 10
	serviceDir    = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// session is what sign-in found: where the API server is and how to prove who
// is asking.
type session struct {
	server     *url.URL
	tls        *tls.Config
	token      func(ctx context.Context, fresh bool) (string, error) // nil with a certificate only
	credential string
	label      string // the context
	inCluster  bool
}

type execEnvKey struct{}

// ExecEnv returns the variables a credential plugin is to be run with, besides
// those of the process. A Run function of a caller reads them from its context.
func ExecEnv(ctx context.Context) []string {
	v, _ := ctx.Value(execEnvKey{}).([]string)
	return v
}

// signIn looks for credentials in the documented order.
func signIn(ctx context.Context, o Options) (*session, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	switch {
	case o.Kubeconfig != "":
		return fromKubeconfig(ctx, o, []string{o.Kubeconfig})
	case getenv("KUBECONFIG") != "":
		return fromKubeconfig(ctx, o, filepath.SplitList(getenv("KUBECONFIG")))
	case getenv("KUBERNETES_SERVICE_HOST") != "" && o.Context == "":
		return fromCluster(o, getenv("KUBERNETES_SERVICE_HOST"), getenv("KUBERNETES_SERVICE_PORT"))
	}
	home := o.Home
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return nil, errors.New("kubernetes: there is no home directory to find a kubeconfig in; name one with --kubeconfig")
		}
	}
	return fromKubeconfig(ctx, o, []string{filepath.Join(home, ".kube", "config")})
}

// fromCluster signs in as the service account of the pod Kestrel runs in.
func fromCluster(o Options, host, port string) (*session, error) {
	dir := o.serviceDir
	if dir == "" {
		dir = serviceDir
	}
	if port == "" {
		port = "443"
	}
	server, err := url.Parse("https://" + net.JoinHostPort(host, port))
	if err != nil || server.Hostname() != host {
		return nil, errors.New("kubernetes: KUBERNETES_SERVICE_HOST and _PORT do not name a server")
	}
	ca, err := readBounded(filepath.Join(dir, "ca.crt"), maxCredential)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: in-cluster: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("kubernetes: in-cluster: ca.crt holds no certificate")
	}
	// The token is rotated while the pod runs, so it is read for every request.
	token := tokenFile(filepath.Join(dir, "token"))
	if _, err := token(context.Background(), false); err != nil {
		return nil, fmt.Errorf("kubernetes: in-cluster: %w", err)
	}
	return &session{
		server: server, tls: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, token: token,
		credential: "service account of this pod", label: "in-cluster", inCluster: true,
	}, nil
}

func fromKubeconfig(ctx context.Context, o Options, files []string) (*session, error) {
	sel, err := readKubeconfig(files, o.Context)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	s := &session{label: model.Short(sel.context, 200)}
	if s.server, err = serverURL(sel.cluster.Server); err != nil {
		return nil, fmt.Errorf("kubernetes: context %q: %w", s.label, err)
	}
	if sel.cluster.ProxyURL != "" {
		return nil, fmt.Errorf("kubernetes: context %q sets proxy-url, which is not supported; use HTTPS_PROXY", s.label)
	}
	u := sel.user
	if u.As != "" || len(u.AsGroups) > 0 {
		// Scanning without it would use more rights than the file asks for.
		return nil, fmt.Errorf("kubernetes: context %q acts as another user (as, as-groups), which is not supported", s.label)
	}

	s.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: sel.cluster.ServerName}
	if sel.cluster.Insecure {
		if !isLoopback(s.server.Hostname()) {
			return nil, fmt.Errorf("kubernetes: context %q sets insecure-skip-tls-verify for %s; Kestrel does not send a credential to a server it can not verify. Set certificate-authority-data instead", s.label, model.Short(s.server.Host, 200))
		}
		s.tls.InsecureSkipVerify = true
	} else {
		ca, err := pemData(sel.cluster.CAData, sel.cluster.CAFile, sel.cluster.dir)
		if err != nil {
			return nil, err
		}
		if ca != nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(ca) {
				return nil, errors.New("kubernetes: the certificate authority of the kubeconfig holds no certificate")
			}
			s.tls.RootCAs = pool
		}
	}

	cert, err := pemData(u.CertData, u.CertFile, u.dir)
	if err != nil {
		return nil, err
	}
	key, err := pemData(u.KeyData, u.KeyFile, u.dir)
	if err != nil {
		return nil, err
	}
	var used []string
	if cert != nil || key != nil {
		if err := s.useCertificate(cert, key); err != nil {
			return nil, err
		}
		used = append(used, "client certificate")
	}
	switch {
	case u.TokenFile != "":
		s.token = tokenFile(resolve(u.TokenFile, u.dir))
		used = append(used, "token file")
	case u.Token != "":
		if err := checkToken(u.Token); err != nil {
			return nil, err
		}
		token := u.Token
		s.token = func(context.Context, bool) (string, error) { return token, nil }
		used = append(used, "token")
	case u.Exec != nil && cert == nil:
		name, err := s.usePlugin(ctx, o, u)
		if err != nil {
			return nil, err
		}
		used = append(used, "exec plugin "+name)
	}
	switch {
	case len(used) > 0:
	case u.Provider != nil:
		return nil, fmt.Errorf("kubernetes: context %q uses auth-provider, which is not supported; use an exec plugin", s.label)
	case u.Username != "":
		return nil, fmt.Errorf("kubernetes: context %q signs in with a user name and password, which is not supported", s.label)
	default:
		return nil, fmt.Errorf("kubernetes: context %q has no client certificate, token or exec plugin", s.label)
	}
	s.credential = strings.Join(used, " and ") + " of context " + s.label
	return s, nil
}

// serverURL checks the address of the API server. It comes from a file that may
// have been handed to the user.
func serverURL(server string) (*url.URL, error) {
	if server == "" {
		return nil, errors.New("the cluster has no server")
	}
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	switch {
	case err != nil:
		return nil, errors.New("the server address can not be read")
	case u.Scheme != "https":
		return nil, fmt.Errorf("the server is reached with %q; only https is supported", model.Short(u.Scheme, 20))
	case u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, errors.New("the server address must be a host, a port and at most a path")
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), strings.TrimRight(u.RawPath, "/")
	return u, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func (s *session) useCertificate(cert, key []byte) error {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return errors.New("kubernetes: the client certificate and key are not a pair that can be used")
	}
	s.tls.Certificates = []tls.Certificate{pair}
	return nil
}

// checkToken refuses what can not be a bearer token, before it reaches a header.
func checkToken(token string) error {
	if token == "" || len(token) > maxToken || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return errors.New("kubernetes: the token is empty or holds characters a token can not have")
	}
	return nil
}

func tokenFile(file string) func(context.Context, bool) (string, error) {
	return func(context.Context, bool) (string, error) {
		data, err := readBounded(file, maxToken)
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		token := string(bytes.TrimSpace(data))
		return token, checkToken(token)
	}
}

type execCredential struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     struct {
		Token   string    `json:"token"`
		Cert    string    `json:"clientCertificateData"`
		Key     string    `json:"clientKeyData"`
		Expires time.Time `json:"expirationTimestamp"`
	} `json:"status"`
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// usePlugin signs in through the program the kubeconfig names, as kubectl does.
// It returns the program's name, which is all that is ever shown of it.
func (s *session) usePlugin(ctx context.Context, o Options, u kubeUser) (string, error) {
	e := u.Exec
	command := e.Command
	if command == "" || strings.ContainsRune(command, 0) {
		return "", errors.New("kubernetes: the exec entry names no command")
	}
	name := model.Short(filepath.Base(command), 100)
	// A bare name is looked up in PATH; a path is relative to the kubeconfig.
	if strings.ContainsRune(command, '/') {
		command = resolve(command, u.dir)
	}
	switch e.APIVersion {
	case "client.authentication.k8s.io/v1", "client.authentication.k8s.io/v1beta1":
	default:
		return "", fmt.Errorf("kubernetes: exec plugin %s: apiVersion %q is not supported", name, model.Short(e.APIVersion, 80))
	}
	if e.Interactive == "Always" {
		return "", fmt.Errorf("kubernetes: exec plugin %s needs a terminal, which a scan does not have", name)
	}
	info, err := json.Marshal(map[string]any{
		"apiVersion": e.APIVersion, "kind": "ExecCredential", "spec": map[string]any{"interactive": false},
	})
	if err != nil {
		return "", err
	}
	variables := []string{"KUBERNETES_EXEC_INFO=" + string(info)}
	for _, v := range e.Env {
		if !envName.MatchString(v.Name) || strings.ContainsRune(v.Value, 0) {
			return "", fmt.Errorf("kubernetes: exec plugin %s: the kubeconfig sets a variable that is not one", name)
		}
		variables = append(variables, v.Name+"="+v.Value)
	}
	run := o.Run
	if run == nil {
		run = runPlugin
	}
	args := slices.Clone(e.Args)

	var mu sync.Mutex
	var cached execCredential
	get := func(ctx context.Context, fresh bool) (execCredential, error) {
		mu.Lock()
		defer mu.Unlock()
		valid := cached.Status.Token != "" && (cached.Status.Expires.IsZero() || time.Until(cached.Status.Expires) > time.Minute)
		if valid && !fresh {
			return cached, nil
		}
		ctx, cancel := context.WithTimeout(context.WithValue(ctx, execEnvKey{}, variables), pluginTimeout)
		defer cancel()
		out, err := run(ctx, command, args...)
		if err != nil {
			// What the program printed may hold a credential, so none of it is shown.
			var exit *exec.ExitError
			why := "could not be run"
			switch {
			case errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist):
				why = "was not found"
			case errors.As(err, &exit):
				why = fmt.Sprintf("failed with exit status %d", exit.ExitCode())
			case ctx.Err() != nil:
				why = "did not answer in time"
			}
			return execCredential{}, fmt.Errorf("kubernetes: exec plugin %s %s; run it by hand to see why", name, why)
		}
		var answer execCredential
		if len(out) > maxPluginOut || json.Unmarshal(out, &answer) != nil || answer.Kind != "ExecCredential" || answer.APIVersion != e.APIVersion {
			return execCredential{}, fmt.Errorf("kubernetes: exec plugin %s did not answer with an ExecCredential of %s", name, e.APIVersion)
		}
		cached = answer
		return answer, nil
	}

	first, err := get(ctx, false)
	if err != nil {
		return "", err
	}
	switch {
	case first.Status.Token != "":
		if err := checkToken(first.Status.Token); err != nil {
			return "", err
		}
		s.token = func(ctx context.Context, fresh bool) (string, error) {
			c, err := get(ctx, fresh)
			if err != nil {
				return "", err
			}
			return c.Status.Token, checkToken(c.Status.Token)
		}
	case first.Status.Cert != "":
		if err := s.useCertificate([]byte(first.Status.Cert), []byte(first.Status.Key)); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("kubernetes: exec plugin %s gave neither a token nor a certificate", name)
	}
	return name, nil
}

// bounded keeps what a program writes, up to a limit. The buffer is not embedded:
// its ReadFrom would go around the limit.
type bounded struct {
	buf  bytes.Buffer
	full bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxPluginOut {
		b.full = true
		return 0, errors.New("the output is too large")
	}
	return b.buf.Write(p)
}

func runPlugin(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), ExecEnv(ctx)...)
	// A child that keeps the pipe open must not hold the scan up.
	cmd.WaitDelay = 2 * time.Second
	var out bounded
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.full {
		return nil, errors.New("the output is too large")
	}
	return out.buf.Bytes(), nil
}
