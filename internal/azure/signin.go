package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
)

const (
	maxTokenFile = 64 << 10
	maxRunOutput = 1 << 20
	runTimeout   = 30 * time.Second
)

type tokenSource func(ctx context.Context, resource string) (token, error)

var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// signIn is what the sign-in found besides tokens.
type signIn struct {
	credential   string
	tenant       string
	subscription string // the one the Azure CLI is set to
}

// signer looks for a credential in the order that is documented: a client secret
// or a federated token from the environment, a managed identity when it was
// asked for, then the Azure CLI. A credential that is configured and fails ends
// the sign-in, so that a scan never runs as someone else than was meant.
func (c *client) signer(ctx context.Context, o Options) (signIn, error) {
	env := o.getenv
	tenant, id := env("AZURE_TENANT_ID"), env("AZURE_CLIENT_ID")
	secret, file := env("AZURE_CLIENT_SECRET"), env("AZURE_FEDERATED_TOKEN_FILE")
	var s signIn
	switch {
	case tenant != "" && id != "" && secret != "":
		s.credential = "client secret from the environment"
		c.source = c.clientCredentials(tenant, func() (url.Values, error) {
			return url.Values{"client_id": {id}, "client_secret": {secret}}, nil
		}, secret)
	case tenant != "" && id != "" && file != "":
		s.credential = "federated token file from the environment"
		c.source = c.clientCredentials(tenant, func() (url.Values, error) {
			// The file is read each time: the platform replaces it.
			assertion, err := readToken(file)
			if err != nil {
				return nil, err
			}
			return url.Values{"client_id": {id}, "client_assertion": {assertion},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}, nil
		}, "")
	case o.ManagedIdentity:
		s.credential = "managed identity"
		source, err := c.managedIdentity(o, id)
		if err != nil {
			return s, err
		}
		c.source = source
	default:
		s.credential = "Azure CLI (az account get-access-token)"
		c.source = c.cli(o, &s)
	}
	s.tenant = tenant
	if _, err := c.token(ctx, c.cloud.armResource()); err != nil {
		return s, fmt.Errorf("azure: sign-in with the %s failed: %w", s.credential, err)
	}
	return s, nil
}

func readToken(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", errors.New("the federated token file can not be opened")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("the federated token file is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil || len(data) > maxTokenFile {
		return "", errors.New("the federated token file can not be read")
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", errors.New("the federated token file is empty")
	}
	return text, nil
}

// clientCredentials asks the sign-in service for a token of an application.
// secret is taken out of any error text.
func (c *client) clientCredentials(tenant string, credential func() (url.Values, error), secret string) tokenSource {
	return func(ctx context.Context, resource string) (token, error) {
		if !tenantName.MatchString(tenant) {
			return token{}, errors.New("AZURE_TENANT_ID is not a tenant id or domain")
		}
		form, err := credential()
		if err != nil {
			return token{}, err
		}
		form.Set("grant_type", "client_credentials")
		form.Set("scope", resource+".default")
		u := url.URL{Scheme: "https", Host: c.cloud.login[0], Path: "/" + tenant + "/oauth2/v2.0/token"}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
		if err != nil {
			return token{}, errors.New("the sign-in request can not be built")
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		data, _, err := c.http.Do(ctx, opSignIn, r, func(q *http.Request) error { c.redirect(q); return nil })
		if err != nil {
			if secret != "" && strings.Contains(err.Error(), secret) {
				err = errors.New(strings.ReplaceAll(err.Error(), secret, "[hidden]"))
			}
			return token{}, err
		}
		return parseToken(data, time.Now())
	}
}

var tenantName = regexp.MustCompile(`^[0-9a-zA-Z][0-9a-zA-Z.-]{0,100}$`)

// parseToken reads the answers of the sign-in service, the metadata service and
// the App Service endpoint, which give numbers as numbers or as strings.
func parseToken(data []byte, now time.Time) (token, error) {
	var a struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
	}
	if err := json.Unmarshal(data, &a); err != nil || a.AccessToken == "" {
		return token{}, errors.New("the sign-in answer holds no token")
	}
	t := token{value: a.AccessToken}
	if n, ok := number(a.ExpiresOn); ok {
		t.expires = time.Unix(n, 0)
	} else if n, ok := number(a.ExpiresIn); ok {
		t.expires = now.Add(time.Duration(n) * time.Second)
	}
	return t, nil
}

func number(raw json.RawMessage) (int64, bool) {
	n, err := strconv.ParseInt(strings.Trim(string(raw), `"`), 10, 64)
	return n, err == nil && n > 0
}

// managedIdentity asks the platform: App Service, Functions and Container Apps
// set an endpoint on loopback, and a machine has the metadata service.
func (c *client) managedIdentity(o Options, clientID string) (tokenSource, error) {
	endpoint, header := o.getenv("IDENTITY_ENDPOINT"), o.getenv("IDENTITY_HEADER")
	op, version := opIdentity, "2018-02-01"
	address := url.URL{Scheme: "http", Host: instanceHost, Path: "/metadata/identity/oauth2/token"}
	if endpoint != "" && header != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "http" || u.User != nil || !loopbackHost(u.Hostname()) {
			return nil, errors.New("azure: IDENTITY_ENDPOINT is not an address on this machine")
		}
		op, version, address = opAppIdentity, "2019-08-01", *u
		c.http = c.newHTTP(u.Host)
	}
	return func(ctx context.Context, resource string) (token, error) {
		u := address
		q := url.Values{"api-version": {version}, "resource": {resource}}
		if clientID != "" {
			q.Set("client_id", clientID)
		}
		u.RawQuery = q.Encode()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return token{}, errors.New("the identity request can not be built")
		}
		data, _, err := c.http.Do(ctx, op, r, func(q *http.Request) error {
			if op == opAppIdentity {
				q.Header.Set("X-IDENTITY-HEADER", header)
			} else {
				q.Header.Set("Metadata", "true")
			}
			c.redirect(q)
			return nil
		})
		if err != nil {
			return token{}, err
		}
		return parseToken(data, time.Now())
	}, nil
}

// newHTTP makes the fetch client. identityHost is the loopback address of the
// App Service identity endpoint, when there is one.
func (c *client) newHTTP(identityHost string) *fetch.Client {
	return fetch.New(fetch.Options{
		Gate:    c.cloud.gate(strings.ToLower(identityHost)),
		Explain: explain,
		// Plain HTTP to this machine is for a test endpoint and the identity
		// endpoint; the gate still holds every operation to its own scheme.
		Loopback: c.endpoint != nil || identityHost != "",
	})
}

// cli asks the Azure CLI, which holds the login of the person at this machine.
func (c *client) cli(o Options, s *signIn) tokenSource {
	return func(ctx context.Context, resource string) (token, error) {
		args := []string{"account", "get-access-token", "--resource", resource, "-o", "json"}
		if guid.MatchString(o.Subscription) {
			args = append(args, "--subscription", o.Subscription)
		}
		run := o.Run
		if run == nil {
			run = command
		}
		out, err := run(ctx, "az", args...)
		if err != nil {
			return token{}, fmt.Errorf("az gave no token (%v); run az login, or set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET", err)
		}
		var a struct {
			AccessToken  string          `json:"accessToken"`
			ExpiresOn    json.RawMessage `json:"expires_on"`
			Subscription string          `json:"subscription"`
			Tenant       string          `json:"tenant"`
		}
		if len(out) > maxRunOutput || json.Unmarshal(out, &a) != nil || a.AccessToken == "" {
			return token{}, errors.New("the answer of az could not be read")
		}
		if s.subscription == "" {
			s.subscription = a.Subscription
		}
		t := token{value: a.AccessToken}
		if n, ok := number(a.ExpiresOn); ok {
			t.expires = time.Unix(n, 0)
		}
		return t, nil
	}
}

// command runs a program with a time limit and bounded output. Its error text
// is left out of the error, which is shown to people and stored.
func command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	out := &bounded{}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.data, nil
}

type bounded struct{ data []byte }

func (b *bounded) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > maxRunOutput {
		return 0, errors.New("the program wrote more than 1 MiB")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
