package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	defaultTrivyTimeout = 30 * time.Minute
	defaultMaxOutput    = 64 << 20
	maxStderr           = 4096
)

// TrivyOptions says how Trivy is run.
type TrivyOptions struct {
	Path       string        // program to run; "" means "trivy" from PATH
	Skip       bool          // do not look for vulnerabilities
	DockerHost string        // passed on as DOCKER_HOST when set
	Timeout    time.Duration // per target; 0 means 30 minutes
	MaxOutput  int           // bytes of output per target; 0 means 64 MiB

	// RegistryHost is the registry that TRIVY_USERNAME, TRIVY_PASSWORD and
	// TRIVY_REGISTRY_TOKEN are for. Trivy offers them to whatever registry it
	// is pointed at, and a scanned cluster or cloud chooses those names, so
	// they are passed on for images of this registry only.
	RegistryHost string

	Snapshots  bool   // also read the disk copies of machines
	AWSProfile string // AWS profile Trivy reads those copies with
}

func (o TrivyOptions) filled() TrivyOptions {
	if o.Path == "" {
		o.Path = "trivy"
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTrivyTimeout
	}
	if o.MaxOutput <= 0 {
		o.MaxOutput = defaultMaxOutput
	}
	return o
}

// The child gets only the variables named here. Everything else stays behind:
// TRIVY_ variables that filter a report, tokens of code hosts, webhook
// addresses and the logins of clouds the target has nothing to do with.
var (
	baseVariables = []string{
		"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CACHE_HOME", "LANG", "LC_ALL",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
		// Where Trivy keeps and fetches its databases and checks.
		"TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY",
	}
	dockerVariables = []string{
		"DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_API_VERSION",
		"XDG_RUNTIME_DIR", "CONTAINERD_ADDRESS", "CONTAINERD_NAMESPACE",
	}
	awsVariables = []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_REGION",
		"AWS_DEFAULT_REGION", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_ROLE_ARN",
		"AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_CA_BUNDLE", "AWS_EC2_METADATA_DISABLED", "AWS_SDK_LOAD_CONFIG",
	}
	// Each of these is keyed to a registry by Trivy or by the file it names.
	registryVariables = []string{
		"DOCKER_CONFIG", "REGISTRY_AUTH_FILE", "XDG_RUNTIME_DIR",
		"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG",
		"AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE",
		"AZURE_CLIENT_CERTIFICATE_PATH",
	}
	// These are not.
	loginVariables = []string{"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN"}
)

// environment returns the named variables of this process.
func environment(names ...[]string) []string {
	wanted := slices.Concat(names...)
	var out []string
	for _, e := range os.Environ() {
		name, value, _ := strings.Cut(e, "=")
		if !slices.Contains(wanted, name) {
			continue
		}
		// Trivy runs in another directory.
		if name == "TRIVY_CACHE_DIR" && value != "" {
			if abs, err := filepath.Abs(value); err == nil {
				e = name + "=" + abs
			}
		}
		out = append(out, e)
	}
	return out
}

var errNoTrivy = errors.New("Trivy was not found")

// runner runs Trivy in a directory of its own. Trivy reads trivy.yaml,
// .trivyignore and trivy-secret.yaml from where it runs, and each can hide
// anything, so that directory is new and empty.
type runner struct {
	opts    TrivyOptions
	program string
	base    string // holds work, home, tmp and bin
}

func newRunner(o TrivyOptions) (*runner, error) {
	program, err := exec.LookPath(o.Path)
	if err == nil {
		program, err = filepath.Abs(program)
	}
	if err != nil {
		return nil, errNoTrivy
	}
	base, err := os.MkdirTemp("", "kestrel-trivy-")
	if err != nil {
		return nil, fmt.Errorf("a directory for Trivy: %w", err)
	}
	for _, sub := range []string{"work", "home", "tmp", "bin"} {
		if err := os.Mkdir(filepath.Join(base, sub), 0o700); err != nil {
			os.RemoveAll(base)
			return nil, fmt.Errorf("a directory for Trivy: %w", err)
		}
	}
	return &runner{opts: o, program: program, base: base}, nil
}

func (r *runner) close() { os.RemoveAll(r.base) }

func (r *runner) dir(name string) string { return filepath.Join(r.base, name) }

// missing is the warning for a Trivy that is not there.
func missing(o TrivyOptions) string {
	return fmt.Sprintf("vulnerabilities were not checked: Trivy was not found (%s). Install Trivy and put it on PATH, or name it with --trivy; --skip-cve leaves them out on purpose.", short(o.Path, 200))
}

// run returns what Trivy printed. log, when given, also reads what it logged.
func (r *runner) run(ctx context.Context, env []string, log io.Writer, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, r.program, args...)
	stdout := &capped{max: r.opts.MaxOutput, stop: cancel}
	stderr := &tail{max: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, io.Writer(stderr)
	if log != nil {
		cmd.Stderr = io.MultiWriter(stderr, log)
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = r.dir("work")
	// A nil environment would hand over everything.
	cmd.Env = append([]string{}, env...)

	err := cmd.Run()
	switch {
	case stdout.over:
		return nil, fmt.Errorf("Trivy's output is larger than %d bytes", r.opts.MaxOutput)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("Trivy did not finish within %s", r.opts.Timeout)
	case err != nil:
		lines := strings.Split(strings.TrimSpace(string(stderr.data)), "\n")
		return nil, fmt.Errorf("Trivy failed: %s: %s", err, cause(lines[len(lines)-1]))
	}
	return stdout.buf.Bytes(), nil
}

// args puts the flags every run has around those of one command. Both of
// "disable" and "skip" are needed to stop Trivy calling home, and without
// --timeout it gives up after 5 minutes, which includes the database downloads
// of a first run. The target comes after "--", so it is never an option.
func (r *runner) args(command string, own []string, target string) []string {
	out := append([]string{command, "--format", "json"}, own...)
	return append(out, "--disable-telemetry", "--skip-version-check", "--timeout", r.opts.Timeout.String(), "--", target)
}

// logged are the flags of a vulnerability scan. --debug is the only level at
// which Trivy says what it could not read.
func logged(more ...string) []string {
	return append([]string{"--debug", "--no-progress", "--scanners", "vuln"}, more...)
}

// An address can hold a password, and an error can quote an address.
var userInfo = regexp.MustCompile(`://[^/\s'"]*@`)

// cause keeps both ends of a long error line: Trivy wraps its errors, so what
// went wrong is at the end.
func cause(line string) string {
	line = userInfo.ReplaceAllString(line, "://")
	const head, end = 100, 300
	if r := []rune(line); len(r) > head+end {
		line = string(r[:head]) + " ... " + string(r[len(r)-end:])
	}
	return short(line, head+end+5)
}

// capped keeps at most max bytes and calls stop when there are more.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
	stop func()
}

func (c *capped) Write(p []byte) (int, error) {
	if c.over || c.buf.Len()+len(p) > c.max {
		c.over = true
		c.stop()
		return 0, errors.New("output limit reached")
	}
	return c.buf.Write(p)
}

// tail keeps the last max bytes.
type tail struct {
	data []byte
	max  int
}

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if len(t.data) > t.max {
		t.data = t.data[len(t.data)-t.max:]
	}
	return len(p), nil
}
