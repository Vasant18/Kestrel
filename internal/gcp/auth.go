package gcp

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	cloudScope = "https://www.googleapis.com/auth/cloud-platform"
	tokenURL   = "https://oauth2.googleapis.com/token"
	maxFile    = 64 << 10 // of a credential or a subject token
)

type accessToken struct {
	value   string
	expires time.Time
}

// login is what signing in found out.
type login struct {
	name    string // which credential, for people
	project string // the project it names, "" when it names none
	quota   string
	fetch   func(context.Context) (accessToken, error)
}

// credentialFile holds the fields of every kind of file that is read.
type credentialFile struct {
	Type           string `json:"type"`
	UniverseDomain string `json:"universe_domain"`
	QuotaProject   string `json:"quota_project_id"`
	ProjectID      string `json:"project_id"`

	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`

	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`

	Audience         string `json:"audience"`
	SubjectTokenType string `json:"subject_token_type"`
	TokenURL         string `json:"token_url"`
	ImpersonationURL string `json:"service_account_impersonation_url"`
	Source           *struct {
		File          string          `json:"file"`
		URL           string          `json:"url"`
		Executable    json.RawMessage `json:"executable"`
		EnvironmentID string          `json:"environment_id"`
		Format        struct {
			Type  string `json:"type"`
			Field string `json:"subject_token_field_name"`
		} `json:"format"`
	} `json:"credential_source"`
}

// signIn finds a credential: the file the environment names, the application
// default file, the metadata service, then gcloud.
func signIn(ctx context.Context, c *client, o Options) (login, error) {
	if file := o.getenv("GOOGLE_APPLICATION_CREDENTIALS"); file != "" {
		l, err := fileLogin(c, file, "GOOGLE_APPLICATION_CREDENTIALS")
		if err != nil {
			return login{}, fmt.Errorf("gcp: GOOGLE_APPLICATION_CREDENTIALS: %w", err)
		}
		return tried(ctx, l)
	}
	if file := defaultFile(o); file != "" {
		l, err := fileLogin(c, file, "application default credentials")
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return login{}, fmt.Errorf("gcp: application default credentials: %w", err)
		default:
			return tried(ctx, l)
		}
	}
	l := metadataLogin(c)
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	token, metaErr := l.fetch(short)
	cancel()
	if metaErr == nil {
		l.fetch = firstThen(token, l.fetch)
		l.project = metadataProject(ctx, c)
		return l, nil
	}
	l, err := tried(ctx, gcloudLogin(o))
	if err != nil {
		return login{}, fmt.Errorf("gcp: no credential: GOOGLE_APPLICATION_CREDENTIALS is not set, there is no application default file, "+
			"this machine gives no token, and %w", err)
	}
	return l, nil
}

// tried gets the first token, so that a credential that does not work is told
// at once.
func tried(ctx context.Context, l login) (login, error) {
	token, err := l.fetch(ctx)
	if err != nil {
		return login{}, fmt.Errorf("%s: %w", l.name, err)
	}
	l.fetch = firstThen(token, l.fetch)
	return l, nil
}

func firstThen(first accessToken, then func(context.Context) (accessToken, error)) func(context.Context) (accessToken, error) {
	used := false
	// The token source calls this under its lock.
	return func(ctx context.Context) (accessToken, error) {
		if !used {
			used = true
			return first, nil
		}
		return then(ctx)
	}
}

// defaultFile is where `gcloud auth application-default login` writes.
func defaultFile(o Options) string {
	const name = "application_default_credentials.json"
	if dir := o.getenv("CLOUDSDK_CONFIG"); dir != "" {
		return filepath.Join(dir, name)
	}
	if runtime.GOOS == "windows" {
		if dir := o.getenv("APPDATA"); dir != "" {
			return filepath.Join(dir, "gcloud", name)
		}
	}
	home := o.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "gcloud", name)
}

// readFile reads a small regular file. Its errors name no content.
func readFile(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("the file can not be read: %w", errors.Unwrap(err))
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("the file can not be read: %w", errors.Unwrap(err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, errors.New("the file can not be read")
	}
	if len(data) > maxFile {
		return nil, errors.New("the file is larger than 64 KiB")
	}
	return data, nil
}

// fileLogin reads a credential file. The file is not trusted: it may have been
// made by someone else to send requests, or other files, somewhere.
func fileLogin(c *client, name, from string) (login, error) {
	data, err := readFile(name)
	if err != nil {
		return login{}, err
	}
	var f credentialFile
	if json.Unmarshal(data, &f) != nil {
		return login{}, errors.New("the file is not a credential in JSON")
	}
	if f.UniverseDomain != "" && f.UniverseDomain != "googleapis.com" {
		return login{}, errors.New("only the googleapis.com universe is supported")
	}
	l := login{quota: f.QuotaProject}
	switch f.Type {
	case "service_account":
		l.name = "service account key of " + model.Short(f.ClientEmail, 200) + " (" + from + ")"
		l.project = f.ProjectID
		l.fetch, err = keyLogin(c, f)
	case "authorized_user":
		l.name = "user credential (" + from + ")"
		l.fetch, err = userLogin(c, f)
	case "external_account":
		l.name = "external account (" + from + ")"
		l.fetch, err = externalLogin(c, f)
	default:
		err = fmt.Errorf("a credential of type %q is not supported", model.Short(f.Type, 60))
	}
	return l, err
}

// googleURL accepts the address of one operation of a token service of Google
// and nothing else.
func googleURL(op, address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("the file names a token address that is not an https address on googleapis.com")
	}
	u.Host = u.Hostname()
	if allow(signInOperations, op, http.MethodPost, u.Host, u.EscapedPath()) != nil {
		return nil, errors.New("the file names a token address that is not one Kestrel asks")
	}
	return u, nil
}

// askToken posts to a token service. Nothing of the request or the answer goes
// into an error.
func askToken(ctx context.Context, c *client, op string, u *url.URL, contentType, body, bearer string, out any) error {
	r, err := c.request(ctx, http.MethodPost, u.Host, u.EscapedPath(), nil, []byte(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", contentType)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	data, _, err := c.signIn.Do(ctx, op, r, nil)
	if err != nil {
		return err
	}
	return decode(op, data, out)
}

// formToken posts a form and reads the OAuth answer.
func formToken(ctx context.Context, c *client, op string, u *url.URL, form url.Values) (accessToken, error) {
	var answer struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   any    `json:"expires_in"`
	}
	if err := askToken(ctx, c, op, u, "application/x-www-form-urlencoded", form.Encode(), "", &answer); err != nil {
		return accessToken{}, err
	}
	return newToken(answer.AccessToken, answer.ExpiresIn)
}

func newToken(value string, expiresIn any) (accessToken, error) {
	if !isToken(value) {
		return accessToken{}, errors.New("the answer holds no access token")
	}
	seconds := 3600.0
	switch v := expiresIn.(type) {
	case float64:
		seconds = v
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			seconds = float64(n)
		}
	}
	seconds = min(max(seconds, 0), 43200)
	return accessToken{value: value, expires: time.Now().Add(time.Duration(seconds) * time.Second)}, nil
}

// isToken reports whether a text is one run of printable characters that can be
// a token.
func isToken(s string) bool {
	return len(s) >= 8 && len(s) <= 16<<10 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// keyLogin signs a JWT with a service account's key and exchanges it.
func keyLogin(c *client, f credentialFile) (func(context.Context) (accessToken, error), error) {
	address := cmp.Or(f.TokenURI, tokenURL)
	u, err := googleURL(opOAuthToken, address)
	if err != nil {
		return nil, err
	}
	key, err := parseKey(f.PrivateKey)
	if err != nil || f.ClientEmail == "" {
		return nil, errors.New("the service account key can not be read")
	}
	return func(ctx context.Context) (accessToken, error) {
		now := time.Now().Unix()
		assertion, err := signJWT(key,
			map[string]any{"alg": "RS256", "typ": "JWT", "kid": f.PrivateKeyID},
			map[string]any{"iss": f.ClientEmail, "scope": cloudScope, "aud": address, "iat": now, "exp": now + 3600})
		if err != nil {
			return accessToken{}, errors.New("the key could not sign")
		}
		return formToken(ctx, c, opOAuthToken, u, url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {assertion},
		})
	}, nil
}

func parseKey(text string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("not a PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if k, ok := key.(*rsa.PrivateKey); ok {
			return k, nil
		}
		return nil, errors.New("not an RSA key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func signJWT(key *rsa.PrivateKey, header, claims map[string]any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// userLogin trades a user's refresh token. It goes to Google's token service
// whatever the file says.
func userLogin(c *client, f credentialFile) (func(context.Context) (accessToken, error), error) {
	if f.ClientID == "" || f.ClientSecret == "" || f.RefreshToken == "" {
		return nil, errors.New("the file lacks a client or a refresh token")
	}
	u, err := googleURL(opOAuthToken, tokenURL)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (accessToken, error) {
		return formToken(ctx, c, opOAuthToken, u, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {f.ClientID},
			"client_secret": {f.ClientSecret},
			"refresh_token": {f.RefreshToken},
		})
	}, nil
}

// externalLogin exchanges a token of another issuer, read from a file.
func externalLogin(c *client, f credentialFile) (func(context.Context) (accessToken, error), error) {
	s := f.Source
	switch {
	case s == nil:
		return nil, errors.New("the file has no credential source")
	case s.Executable != nil:
		return nil, errors.New("the file asks for a program to be run for the token, which Kestrel does not do")
	case s.URL != "" || s.EnvironmentID != "" || s.File == "":
		return nil, errors.New("only a subject token from a file is supported")
	case s.Format.Type != "" && s.Format.Type != "text" && s.Format.Type != "json":
		return nil, errors.New("the format of the subject token is not text or json")
	}
	sts, err := googleURL(opSTSToken, f.TokenURL)
	if err != nil {
		return nil, err
	}
	var impersonate *url.URL
	if f.ImpersonationURL != "" {
		if impersonate, err = googleURL(opImpersonate, f.ImpersonationURL); err != nil {
			return nil, err
		}
	}
	return func(ctx context.Context) (accessToken, error) {
		data, err := readFile(s.File)
		if err != nil {
			return accessToken{}, fmt.Errorf("the subject token: %w", err)
		}
		subject := strings.TrimSpace(string(data))
		if s.Format.Type == "json" {
			var fields map[string]any
			_ = json.Unmarshal(data, &fields)
			subject, _ = fields[s.Format.Field].(string)
		}
		if !isToken(subject) {
			return accessToken{}, errors.New("the subject token file holds no token")
		}
		token, err := formToken(ctx, c, opSTSToken, sts, url.Values{
			"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
			"audience":             {f.Audience},
			"scope":                {cloudScope},
			"subject_token":        {subject},
			"subject_token_type":   {f.SubjectTokenType},
		})
		if err != nil || impersonate == nil {
			return token, err
		}
		body, err := json.Marshal(map[string]any{"scope": []string{cloudScope}, "lifetime": "3600s"})
		if err != nil {
			return accessToken{}, err
		}
		var answer struct {
			AccessToken string    `json:"accessToken"`
			ExpireTime  time.Time `json:"expireTime"`
		}
		if err := askToken(ctx, c, opImpersonate, impersonate, "application/json", string(body), token.value, &answer); err != nil {
			return accessToken{}, err
		}
		return newToken(answer.AccessToken, time.Until(answer.ExpireTime).Seconds())
	}, nil
}

// metadataGet asks the metadata service of the machine.
func metadataGet(ctx context.Context, c *client, op, path string) ([]byte, error) {
	r, err := c.request(ctx, http.MethodGet, metadataHost, metadataBase+path, nil, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Metadata-Flavor", "Google")
	data, header, err := c.signIn.Do(ctx, op, r, nil)
	if err != nil {
		return nil, err
	}
	if header.Get("Metadata-Flavor") != "Google" {
		return nil, errors.New("what answered is not the metadata service")
	}
	return data, nil
}

func metadataLogin(c *client) login {
	return login{name: "metadata service of this machine", fetch: func(ctx context.Context) (accessToken, error) {
		data, err := metadataGet(ctx, c, opMetadata, "instance/service-accounts/default/token")
		if err != nil {
			return accessToken{}, err
		}
		var answer struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   any    `json:"expires_in"`
		}
		if err := decode(opMetadata, data, &answer); err != nil {
			return accessToken{}, err
		}
		return newToken(answer.AccessToken, answer.ExpiresIn)
	}}
}

func metadataProject(ctx context.Context, c *client) string {
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	data, err := metadataGet(short, c, opMetaProject, "project/project-id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func gcloudLogin(o Options) login {
	run := o.Run
	if run == nil {
		run = runCommand
	}
	return login{name: "gcloud auth print-access-token", fetch: func(ctx context.Context) (accessToken, error) {
		out, err := run(ctx, "gcloud", "auth", "print-access-token")
		if err != nil {
			return accessToken{}, errors.New("gcloud gave no token: it is not installed or not signed in")
		}
		// gcloud does not say how long the token lasts; it is at most an hour.
		return newToken(strings.TrimSpace(string(out)), 1800.0)
	}}
}

// bounded keeps the first 64 KiB of what a command writes.
type bounded struct{ data []byte }

func (b *bounded) Write(p []byte) (int, error) {
	b.data = append(b.data, p[:min(len(p), maxFile-len(b.data))]...)
	return len(p), nil
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bounded
	cmd.Stdout = &out
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out.data, nil
}
