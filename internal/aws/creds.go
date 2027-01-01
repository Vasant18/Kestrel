package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxCommandOutput = 1 << 20
	maxTokenFile     = 64 << 10
	renewBefore      = 5 * time.Minute
)

// credentialCache holds the keys and asks for new ones before they end.
type credentialCache struct {
	mu    sync.Mutex
	keys  keys
	fresh func(ctx context.Context) (keys, error)
	now   func() time.Time
}

func (c *credentialCache) get(ctx context.Context) (keys, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys.AccessKeyID == "" || !c.keys.Expires.IsZero() && c.now().After(c.keys.Expires.Add(-renewBefore)) {
		k, err := c.fresh(ctx)
		if err != nil {
			// Keys that have not ended yet still work.
			if c.keys.AccessKeyID != "" && c.now().Before(c.keys.Expires) {
				return c.keys, nil
			}
			return keys{}, fmt.Errorf("the credentials could not be renewed: %w", err)
		}
		c.keys = k
	}
	return c.keys, nil
}

// signIn is what the environment of a scan offers.
type signIn struct {
	client  *client
	getenv  func(string) string
	run     func(ctx context.Context, name string, args ...string) ([]byte, error)
	profile string
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:/+=, -]{0,127}$`)

// credentials looks in the places AWS tools look, in their order, and returns
// which one was used. A place that is set up but does not work is an error: the
// scan must not quietly use another identity.
func (s *signIn) credentials(ctx context.Context) (*credentialCache, string, error) {
	if s.profile != "" {
		if !profileName.MatchString(s.profile) {
			return nil, "", errors.New("aws: the profile name has a character that is not allowed")
		}
		return s.use(ctx, "profile "+s.profile+" through the AWS CLI", func(ctx context.Context) (keys, error) { return s.cli(ctx, s.profile) })
	}
	if id, secret := s.getenv("AWS_ACCESS_KEY_ID"), s.getenv("AWS_SECRET_ACCESS_KEY"); id != "" || secret != "" {
		if id == "" || secret == "" {
			return nil, "", errors.New("aws: only one of AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY is set")
		}
		k := keys{AccessKeyID: id, SecretAccessKey: secret, SessionToken: s.getenv("AWS_SESSION_TOKEN")}
		return s.use(ctx, "environment variables", func(context.Context) (keys, error) { return k, nil })
	}
	if file, role := s.getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), s.getenv("AWS_ROLE_ARN"); file != "" && role != "" {
		return s.use(ctx, "a web identity token for "+model.Short(role, 200), func(ctx context.Context) (keys, error) { return s.webIdentity(ctx, file, role) })
	}
	// A named profile is a choice of identity, so the machine's own does not
	// come before it.
	if named := s.getenv("AWS_PROFILE"); named != "" {
		if !profileName.MatchString(named) {
			return nil, "", errors.New("aws: AWS_PROFILE has a character that is not allowed")
		}
		return s.use(ctx, "profile "+named+" of AWS_PROFILE through the AWS CLI", func(ctx context.Context) (keys, error) { return s.cli(ctx, named) })
	}
	if s.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" || s.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") != "" {
		address, err := s.containerAddress()
		if err != nil {
			return nil, "", err
		}
		s.client.gate.container = address
		s.client.build(loopbackHost(address.Hostname()))
		return s.use(ctx, "the container credential endpoint", s.container)
	}
	if !strings.EqualFold(s.getenv("AWS_EC2_METADATA_DISABLED"), "true") {
		// Most machines have no metadata service, so a failure here moves on.
		if k, err := s.instance(ctx); err == nil {
			cache := &credentialCache{keys: k, fresh: s.instance, now: s.client.now}
			return cache, "the instance metadata service (IMDSv2)", nil
		}
	}
	cache, name, err := s.use(ctx, "the AWS CLI", func(ctx context.Context) (keys, error) { return s.cli(ctx, "") })
	if err != nil {
		return nil, "", fmt.Errorf("aws: no credentials were found in the environment, the instance metadata or the AWS CLI: %w", err)
	}
	return cache, name, nil
}

func (s *signIn) use(ctx context.Context, name string, fresh func(context.Context) (keys, error)) (*credentialCache, string, error) {
	cache := &credentialCache{fresh: fresh, now: s.client.now}
	if _, err := cache.get(ctx); err != nil {
		return nil, "", fmt.Errorf("aws: %s: %w", name, err)
	}
	return cache, name, nil
}

// answer is the credential form of the CLI, the metadata service and the
// container endpoint.
type answer struct {
	Version         int
	Code            string
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Token           string
	Expiration      string
}

func parseKeys(data []byte) (keys, error) {
	var a answer
	if json.Unmarshal(data, &a) != nil {
		return keys{}, errors.New("the credentials could not be read")
	}
	k := keys{AccessKeyID: a.AccessKeyID, SecretAccessKey: a.SecretAccessKey, SessionToken: firstOf(a.SessionToken, a.Token)}
	if k.AccessKeyID == "" || k.SecretAccessKey == "" {
		if a.Code != "" && a.Code != "Success" {
			return keys{}, fmt.Errorf("no credentials were given: %s", model.Short(a.Code, 100))
		}
		return keys{}, errors.New("the answer holds no credentials")
	}
	if a.Expiration != "" {
		t, err := time.Parse(time.RFC3339, a.Expiration)
		if err != nil {
			return keys{}, errors.New("the end of the credentials could not be read")
		}
		k.Expires = t
	}
	return k, nil
}

func (s *signIn) cli(ctx context.Context, profile string) (keys, error) {
	args := []string{"configure", "export-credentials", "--format", "process"}
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	out, err := s.run(ctx, "aws", args...)
	if err != nil {
		return keys{}, err
	}
	defer clear(out)
	return parseKeys(out)
}

// runCommand runs the AWS CLI with a time limit and a bounded answer. What it
// printed is never part of an error, only what it said on its error stream.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, problem bounded
	out.max, problem.max = maxCommandOutput, 4096
	cmd.Stdout, cmd.Stderr = &out, &problem
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("%s is not installed", name)
		}
		return nil, fmt.Errorf("%s failed: %s", name, model.Short(problem.buf.String(), 200))
	}
	if out.cut {
		return nil, fmt.Errorf("%s printed more than is read", name)
	}
	return out.buf.Bytes(), nil
}

type bounded struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (b *bounded) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - b.buf.Len(); n > room {
		p, b.cut = p[:room], true
	}
	b.buf.Write(p)
	return n, nil
}

func readTokenFile(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", errors.New("the token file can not be read")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil || len(data) > maxTokenFile {
		return "", errors.New("the token file can not be read")
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("the token file does not hold one token")
	}
	return token, nil
}

// stsCredentials is the credential part of an STS answer.
type stsCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Expiration      string
}

func (c stsCredentials) keys() (keys, error) {
	t, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return keys{}, errors.New("the answer holds no credentials")
	}
	return keys{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expires: t}, nil
}

func sessionName(s string) string {
	if regexp.MustCompile(`^[\w+=,.@-]{2,64}$`).MatchString(s) {
		return s
	}
	return "kestrel"
}

func (s *signIn) webIdentity(ctx context.Context, file, role string) (keys, error) {
	token, err := readTokenFile(file)
	if err != nil {
		return keys{}, err
	}
	var out struct {
		Credentials stsCredentials `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	data, _, err := s.client.send(ctx, request{op: "sts:AssumeRoleWithWebIdentity", region: s.client.part.home, form: url.Values{
		"RoleArn": {role}, "RoleSessionName": {sessionName(s.getenv("AWS_ROLE_SESSION_NAME"))}, "WebIdentityToken": {token},
	}}, nil)
	if err != nil {
		return keys{}, err
	}
	if err := unmarshalXML(data, &out); err != nil {
		return keys{}, err
	}
	return out.Credentials.keys()
}

// containerHosts are the addresses that may be asked over plain HTTP, because
// they are on this machine or given by the service that runs it.
var containerHosts = []string{"169.254.170.2", "169.254.170.23", "fd00:ec2::23"}

// containerAddress reads where the credentials of a container are. Its token is
// sent there, so a plain address must be a local one.
func (s *signIn) containerAddress() (*url.URL, error) {
	bad := errors.New("aws: the container credential address is not allowed: it has to be https, loopback or the container service")
	if relative := s.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); relative != "" {
		u, err := url.Parse("http://169.254.170.2" + relative)
		if err != nil || u.Host != "169.254.170.2" || u.User != nil || !strings.HasPrefix(relative, "/") {
			return nil, bad
		}
		return u, nil
	}
	u, err := url.Parse(s.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"))
	if err != nil || u.User != nil || u.Host == "" {
		return nil, bad
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		host := u.Hostname()
		if addr, err := netip.ParseAddr(host); loopbackHost(host) || err == nil && slices.Contains(containerHosts, addr.String()) {
			return u, nil
		}
	}
	return nil, bad
}

func (s *signIn) container(ctx context.Context) (keys, error) {
	address := *s.client.gate.container
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return keys{}, errors.New("the container credential address can not be used")
	}
	token := s.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if file := s.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); file != "" {
		if token, err = readTokenFile(file); err != nil {
			return keys{}, err
		}
	}
	if token != "" {
		if strings.ContainsAny(token, "\r\n") {
			return keys{}, errors.New("the container token holds a line break")
		}
		r.Header.Set("Authorization", token)
	}
	s.client.direct(r)
	data, _, err := s.client.api.Do(ctx, "container:Credentials", r, nil)
	if err != nil {
		return keys{}, err
	}
	defer clear(data)
	return parseKeys(data)
}

const imds = "http://169.254.169.254"

var instanceRoleName = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)

// metadataToken opens a session with the instance metadata service. Version 1,
// without a session, is never used.
func (s *signIn) metadataToken(ctx context.Context) (string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, imds+"/latest/api/token", nil)
	if err != nil {
		return "", err
	}
	r.Header.Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
	s.client.direct(r)
	data, _, err := s.client.metadata.Do(ctx, "imds:Token", r, nil)
	token := strings.TrimSpace(string(data))
	if err == nil && (token == "" || len(token) > 4096 || strings.ContainsAny(token, "\r\n")) {
		err = errors.New("the metadata service gave no token")
	}
	return token, err
}

func (s *signIn) metadataGet(ctx context.Context, token, path string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, imds+path, nil)
	if err != nil {
		return nil, errors.New("the metadata address can not be built")
	}
	r.Header.Set("X-Aws-Ec2-Metadata-Token", token)
	s.client.direct(r)
	data, _, err := s.client.metadata.Do(ctx, "imds:Get", r, nil)
	return data, err
}

func (s *signIn) instance(ctx context.Context) (keys, error) {
	const list = "/latest/meta-data/iam/security-credentials/"
	token, err := s.metadataToken(ctx)
	if err != nil {
		return keys{}, err
	}
	data, err := s.metadataGet(ctx, token, list)
	if err != nil {
		return keys{}, err
	}
	role, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
	if !instanceRoleName.MatchString(role) {
		return keys{}, errors.New("the machine has no role")
	}
	if data, err = s.metadataGet(ctx, token, list+role); err != nil {
		return keys{}, err
	}
	defer clear(data)
	return parseKeys(data)
}

// instanceRegion is the region of the machine, or "".
func (s *signIn) instanceRegion(ctx context.Context) string {
	token, err := s.metadataToken(ctx)
	if err != nil {
		return ""
	}
	data, err := s.metadataGet(ctx, token, "/latest/meta-data/placement/region")
	if region := strings.TrimSpace(string(data)); err == nil && regionName.MatchString(region) {
		return region
	}
	return ""
}

var roleARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)

// assume takes on a role with the keys that were found, for a scan of another
// account.
func (s *signIn) assume(base *credentialCache, role, home string) *credentialCache {
	return &credentialCache{now: s.client.now, fresh: func(ctx context.Context) (keys, error) {
		data, _, err := s.client.send(ctx, request{op: "sts:AssumeRole", region: home, form: url.Values{
			"RoleArn": {role}, "RoleSessionName": {sessionName(s.getenv("AWS_ROLE_SESSION_NAME"))}, "DurationSeconds": {"3600"},
		}}, base)
		if err != nil {
			return keys{}, err
		}
		var out struct {
			Credentials stsCredentials `xml:"AssumeRoleResult>Credentials"`
		}
		if err := unmarshalXML(data, &out); err != nil {
			return keys{}, err
		}
		return out.Credentials.keys()
	}}
}
