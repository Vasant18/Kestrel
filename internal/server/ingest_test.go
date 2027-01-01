package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
)

type upload struct {
	path, token, encoding, kind string
	body                        []byte
	cookie                      *http.Cookie
	remote                      string
	length                      int64 // said in Content-Length; 0: the body's own
}

func (f *fixture) send(u upload) int {
	f.t.Helper()
	header := map[string]string{"Content-Type": "application/json"}
	if u.kind != "" {
		header["Content-Type"] = u.kind
	}
	if u.token != "" {
		header["Authorization"] = "Bearer " + u.token
	}
	if u.encoding != "" {
		header["Content-Encoding"] = u.encoding
	}
	if u.path == "" {
		u.path = "/api/ingest/scan"
	}
	return f.do(call{method: "POST", target: u.path, body: bytes.NewReader(u.body), header: header, cookie: u.cookie, remote: u.remote, length: u.length}).Code
}

func packed(data []byte) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write(data)
	_ = z.Close()
	return b.Bytes()
}

// stored counts the scans and alerts, to see that a refused push left nothing.
func (f *fixture) stored() string {
	f.t.Helper()
	var out []string
	for _, w := range []string{"alpha", "beta", "default"} {
		scans, err := f.store.LatestScans(context.Background(), w)
		if err != nil {
			f.t.Fatal(err)
		}
		alerts, err := f.store.Alerts(context.Background(), w, 0)
		if err != nil {
			f.t.Fatal(err)
		}
		data, _ := json.Marshal([]any{scans, alerts})
		out = append(out, string(data))
	}
	return strings.Join(out, "\n")
}

func TestTokenMisuse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	body, _ := json.Marshal(scan)
	before := f.stored()

	ending, made, err := f.hub.CreateToken(ctx, "alpha", "aws:111122223333", f.clock.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string]upload{
		"no token":                 {body: body},
		"a made up token":          {body: body, token: "kst_" + strings.Repeat("A", 43)},
		"a session instead":        {body: body, cookie: f.sessions["admin"]},
		"the session as token":     {body: body, token: f.sessions["admin"].Value},
		"the token in the address": {body: body, path: "/api/ingest/scan?token=" + f.tokens["alpha"]},
	} {
		f.o401(t, name, u)
	}
	// Another tenant's token can not write this source.
	if got := f.send(upload{body: body, token: f.tokens["beta"]}); got != http.StatusForbidden {
		t.Errorf("a scan of another source: %d", got)
	}
	alert := func(source string) []byte {
		return []byte(`{"alerts":[{"rule_id":"R","severity":"LOW","source":"` + source + `"}]}`)
	}
	if got := f.send(upload{path: "/api/ingest/alerts", body: alert("aws:111122223333"), token: f.tokens["beta"]}); got != 403 {
		t.Errorf("an alert of another source: %d", got)
	}
	if got := f.send(upload{path: "/api/ingest/alerts", token: f.tokens["beta"],
		body: []byte(`{"alerts":[{"rule_id":"R","severity":"LOW","activity":{"id":"1","provider":"kubernetes","time":"2026-03-01T00:00:00Z"}}]}`)}); got != 403 {
		t.Errorf("an audit event of another provider: %d", got)
	}
	if after := f.stored(); after != before {
		t.Error("a refused push changed the database")
	}
	// A token reads nothing.
	for _, r := range (&server{o: f.options}).routes() {
		if r.method != http.MethodGet || r.access == public {
			continue
		}
		w := f.do(call{method: "GET", target: r.path, header: map[string]string{"Authorization": "Bearer " + f.tokens["alpha"]}})
		if w.Code != 401 {
			t.Errorf("GET %s with a token: %d", r.path, w.Code)
		}
	}
	f.clock.advance(time.Hour)
	f.o401(t, "expired", upload{body: body, token: ending})
	f.clock.advance(-time.Hour)
	if got := f.send(upload{body: body, token: ending}); got != 202 {
		t.Errorf("before it expired: %d", got)
	}
	if err := f.hub.RevokeToken(ctx, made.ID); err != nil {
		t.Fatal(err)
	}
	f.o401(t, "revoked", upload{body: body, token: ending})
}

func (f *fixture) o401(t *testing.T, name string, u upload) {
	t.Helper()
	if got := f.send(u); got != http.StatusUnauthorized {
		t.Errorf("%s: %d", name, got)
	}
}

func TestGuessedTokensAreLimited(t *testing.T) {
	t.Parallel()
	f := newFixture(t, overTLS)
	bad := upload{token: "kst_" + strings.Repeat("A", 43), remote: "192.0.2.60:1"}
	for range tokenFailures {
		if got := f.send(bad); got != 401 {
			t.Fatal(got)
		}
	}
	if got := f.send(bad); got != 429 {
		t.Errorf("after %d failures: %d", tokenFailures, got)
	}
	// Good pushes are not counted.
	for range tokenFailures + 5 {
		if got := f.send(upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[]}`), token: f.tokens["alpha"]}); got != 202 {
			t.Fatal(got)
		}
	}
}

func scanJSON(change func(m map[string]any)) []byte {
	m := map[string]any{
		"source":   map[string]any{"kind": "aws", "id": "111122223333", "label": "x"},
		"taken_at": "2026-03-01T12:00:00Z", "complete": true, "warnings": nil, "nodes": []any{}, "edges": []any{},
	}
	if change != nil {
		change(m)
	}
	data, _ := json.Marshal(m)
	return data
}

func withNode(id, typ string, properties map[string]any) []byte {
	return scanJSON(func(m map[string]any) {
		m["nodes"] = []any{map[string]any{"id": id, "type": typ, "label": "l", "properties": properties}}
	})
}

func withEdge(from, typ, to string, properties map[string]any) []byte {
	return scanJSON(func(m map[string]any) {
		m["edges"] = []any{map[string]any{"from": from, "to": to, "type": typ, "properties": properties}}
	})
}

func TestHostileUploads(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(_ *Options, ho *hub.Options) {
		ho.Limits = hub.Limits{Compressed: 256 << 10, Opened: 8 << 20, Nodes: 10_000, Edges: 100, AlertBytes: 64 << 10, Alerts: 10, AlertsPerMinute: 25}
	})
	token := f.tokens["alpha"]
	before := f.stored()
	long := strings.Repeat("x", 4097)
	bucket := "bucket:aws:b"
	many := func(n int, one any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = one
		}
		return out
	}
	// A gzip bomb: little on the wire, far more than the limit once opened.
	bomb := packed(append([]byte(`{"warnings":[`), bytes.Repeat([]byte(" "), 100<<20)...))
	if len(bomb) > 256<<10 {
		t.Fatal("the bomb is too large for the test", len(bomb))
	}
	for name, c := range map[string]struct {
		u    upload
		want int
	}{
		"gzip bomb":        {upload{body: bomb, encoding: "gzip"}, 413},
		"too much as sent": {upload{body: bytes.Repeat([]byte(" "), 300<<10)}, 413},
		"too many nodes":   {upload{body: scanJSON(func(m map[string]any) { m["nodes"] = many(10_001, map[string]any{"id": bucket, "type": "BUCKET"}) }), encoding: ""}, 413},
		"too many edges": {upload{body: scanJSON(func(m map[string]any) {
			m["edges"] = many(101, map[string]any{"from": "internet", "type": "EXPOSES", "to": bucket})
		})}, 413},
		"too many warnings": {upload{body: packed(scanJSON(func(m map[string]any) { m["warnings"] = many(10_001, "w") })), encoding: "gzip"}, 413},
		"one huge element":  {upload{body: packed(scanJSON(func(m map[string]any) { m["warnings"] = []any{strings.Repeat("x", 5<<20)} })), encoding: "gzip"}, 413},
		"long warning":      {upload{body: scanJSON(func(m map[string]any) { m["warnings"] = []any{long} })}, 400},
		"long id":           {upload{body: withNode("bucket:aws:"+long, "BUCKET", nil)}, 400},
		"long label": {upload{body: scanJSON(func(m map[string]any) {
			m["nodes"] = []any{map[string]any{"id": bucket, "type": "BUCKET", "label": long}}
		})}, 400},
		"long source label": {upload{body: scanJSON(func(m map[string]any) {
			m["source"] = map[string]any{"kind": "aws", "id": "111122223333", "label": long}
		})}, 400},
		"long property":            {upload{body: withNode(bucket, "BUCKET", map[string]any{"region": long})}, 400},
		"long list entry":          {upload{body: withNode(bucket, "BUCKET", map[string]any{"tags": []any{long}})}, 400},
		"long edge property":       {upload{body: withEdge("internet", "EXPOSES", bucket, map[string]any{"condition": long})}, 400},
		"unknown property":         {upload{body: withNode(bucket, "BUCKET", map[string]any{"made_up": true})}, 400},
		"wrong kind of property":   {upload{body: withNode(bucket, "BUCKET", map[string]any{"public": "no"})}, 400},
		"nested property":          {upload{body: withNode(bucket, "BUCKET", map[string]any{"tags": map[string]any{}})}, 400},
		"unknown edge property":    {upload{body: withEdge("internet", "EXPOSES", bucket, map[string]any{"made_up": 1})}, 400},
		"unknown node type":        {upload{body: withNode("thing:aws:x", "THING", nil)}, 400},
		"unknown edge type":        {upload{body: withEdge("internet", "OWNS", bucket, nil)}, 400},
		"id of another kind":       {upload{body: withNode("bucket:gcp:x", "BUCKET", nil)}, 400},
		"a container from aws":     {upload{body: withNode("container:abc", "CONTAINER", nil)}, 400},
		"an id of no kind":         {upload{body: withNode("made-up", "BUCKET", nil)}, 400},
		"an id with no kind in it": {upload{body: withNode("bucket::x", "BUCKET", nil)}, 400},
		"control in an id":         {upload{body: withNode("bucket:aws:a\nb", "BUCKET", nil)}, 400},
		"retyped shared id":        {upload{body: withNode("data:card", "BUCKET", nil)}, 400},
		"retyped internet":         {upload{body: withNode("internet", "BUCKET", nil)}, 400},
		"retyped resource":         {upload{body: withNode(bucket, "IDENTITY", nil)}, 400},
		"edge from another kind":   {upload{body: withEdge("identity:azure:x", "CAN_READ", bucket, nil)}, 400},
		"edge to another kind":     {upload{body: withEdge(bucket, "CAN_READ", "bucket:kubernetes:x", nil)}, 400},
		"future time":              {upload{body: scanJSON(func(m map[string]any) { m["taken_at"] = "2026-03-01T12:03:00Z" })}, 400},
		"no time":                  {upload{body: scanJSON(func(m map[string]any) { delete(m, "taken_at") })}, 400},
		"findings of the host":     {upload{body: scanJSON(func(m map[string]any) { m["findings"] = []any{} })}, 400},
		"unknown field of node":    {upload{body: scanJSON(func(m map[string]any) { m["nodes"] = []any{map[string]any{"id": bucket, "type": "BUCKET", "x": 1}} })}, 400},
		"field given twice":        {upload{body: []byte(`{"nodes":[],"nodes":[]}`)}, 400},
		"more after the object":    {upload{body: append(scanJSON(nil), []byte(`{}`)...)}, 400},
		"not JSON":                 {upload{body: []byte("hello")}, 400},
		"an array":                 {upload{body: []byte("[]")}, 400},
		"cut short":                {upload{body: scanJSON(nil)[:40]}, 400},
		"not gzip":                 {upload{body: scanJSON(nil), encoding: "gzip"}, 400},
		"gzip cut short":           {upload{body: packed(scanJSON(nil))[:30], encoding: "gzip"}, 400},
		"another compression":      {upload{body: scanJSON(nil), encoding: "br"}, 415},
		"another content type":     {upload{body: scanJSON(nil), kind: "text/plain"}, 415},
		"too many alerts":          {upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[` + strings.Repeat(`{"rule_id":"r","severity":"LOW"},`, 10) + `{"rule_id":"r","severity":"LOW"}]}`)}, 413},
		"alerts too large":         {upload{path: "/api/ingest/alerts", body: packed(append([]byte(`{"alerts":[`), bytes.Repeat([]byte(" "), 1<<20)...)), encoding: "gzip"}, 413},
		"alert from the future":    {upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[{"rule_id":"r","severity":"LOW","event":{"timestamp":"2027-01-01T00:00:00Z"}}]}`)}, 400},
		"alert with long text":     {upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[{"rule_id":"r","severity":"LOW","message":"` + long + `"}]}`)}, 400},
		"alert of no severity":     {upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[{"rule_id":"r","severity":"BAD"}]}`)}, 400},
		"one bad alert of two":     {upload{path: "/api/ingest/alerts", body: []byte(`{"alerts":[{"rule_id":"r","severity":"LOW"},{"severity":"LOW"}]}`)}, 400},
	} {
		c.u.token = token
		start := time.Now()
		if got := f.send(c.u); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
		if time.Since(start) > 20*time.Second {
			t.Errorf("%s took %s", name, time.Since(start))
		}
	}
	if after := f.stored(); after != before {
		t.Error("a refused push left something behind")
	}
	// The plain form of each of these is taken. In this order: an older scan
	// does not follow a newer one.
	for _, c := range []struct {
		name string
		body []byte
	}{
		{"plain", scanJSON(nil)},
		{"shared ids", withEdge("internet", "EXPOSES", "secret:x:Y", nil)},
		{"own node", withNode(bucket, "BUCKET", map[string]any{"public": false, "tags": []any{"a=b"}})},
		{"a clock a minute ahead", scanJSON(func(m map[string]any) { m["taken_at"] = "2026-03-01T12:01:00Z" })},
	} {
		if got := f.send(upload{body: c.body, token: token}); got != 202 {
			t.Errorf("%s: %d", c.name, got)
		}
	}
	// A warning means the scan is not complete, whatever it says.
	f.push("/api/ingest/scan", token, json.RawMessage(scanJSON(func(m map[string]any) {
		m["taken_at"], m["warnings"] = "2026-03-01T12:01:00Z", []any{"denied"}
	})), 202)
	scans, err := f.store.LatestScans(context.Background(), "alpha")
	if err != nil || len(scans) != 1 || scans[0].Complete {
		t.Errorf("%+v %v", scans, err)
	}

	// One token can not push the other tenants' alerts out at will.
	ten := []byte(`{"alerts":[` + strings.Repeat(`{"rule_id":"r","severity":"LOW"},`, 9) + `{"rule_id":"r","severity":"LOW"}]}`)
	var codes []int
	for range 3 {
		codes = append(codes, f.send(upload{path: "/api/ingest/alerts", body: ten, token: token}))
	}
	if codes[0] != 202 || codes[1] != 202 || codes[2] != 429 {
		t.Error("the rate of one token:", codes)
	}
}

// The client and the server agree on the form.
func TestClientPushesToTheHub(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	c, err := hub.NewClient(srv.URL, f.tokens["alpha"])
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.clock.advance(time.Minute)
	scan, _ := tenantScan("alpha", "111122223333", f.clock.now())
	scan.Nodes = append(scan.Nodes, model.Node{ID: "bucket:aws:111122223333/pushed", Type: model.NodeBucket, Label: "pushed-bucket",
		Properties: map[string]any{model.PropPublic: true, model.PropMinTLS: 1.2, model.PropTags: []string{"a=b"}}})
	if err := c.PushScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	ok := true
	if err := c.PushAlerts(ctx, []model.EnrichedAlert{{RuleID: "CLOUD-001", Severity: "HIGH", Message: "Audit log turned off",
		Activity: &model.ActivityEvent{ID: "e", Provider: "aws", Action: "cloudtrail.amazonaws.com:StopLogging", Time: f.clock.now(), Succeeded: &ok}}}); err != nil {
		t.Fatal(err)
	}
	f.hub.Wait()
	if got := get[findingsResponse](f, "va", "/api/findings?q=pushed-bucket"); got.Total != 1 {
		t.Error("the pushed bucket has no finding", got.Total)
	}
	body := f.as("va", "GET", "/api/alerts").Body.String()
	if !strings.Contains(body, "Audit log turned off") || !strings.Contains(body, `"source":"aws:111122223333"`) {
		t.Error(body)
	}
	other, _ := tenantScan("beta", "999988887777", f.clock.now())
	if err := c.PushScan(ctx, other); err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), f.tokens["alpha"]) {
		t.Error(err)
	}
}

func certificate(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}

func TestListenRules(t *testing.T) {
	cert, key, pool := certificate(t)
	for name, c := range map[string]struct {
		o      ListenOptions
		ok     bool
		secure bool
	}{
		"local":                  {ListenOptions{Address: "127.0.0.1"}, true, false},
		"local hub":              {ListenOptions{Address: "127.0.0.1", Hub: true}, true, false},
		"localhost hub":          {ListenOptions{Address: "localhost", Hub: true}, true, false},
		"open without a login":   {ListenOptions{Address: "0.0.0.0"}, true, false},
		"open hub without TLS":   {ListenOptions{Address: "0.0.0.0", Hub: true}, false, false},
		"open hub behind proxy":  {ListenOptions{Address: "0.0.0.0", Hub: true, BehindTLSProxy: true}, true, false},
		"open hub with TLS":      {ListenOptions{Address: "0.0.0.0", Hub: true, CertFile: cert, KeyFile: key}, true, true},
		"no address":             {ListenOptions{Hub: true}, false, false},
		"certificate alone":      {ListenOptions{Address: "127.0.0.1", CertFile: cert}, false, false},
		"key alone":              {ListenOptions{Address: "127.0.0.1", KeyFile: key}, false, false},
		"both ways":              {ListenOptions{Address: "127.0.0.1", CertFile: cert, KeyFile: key, BehindTLSProxy: true}, false, false},
		"a file that is missing": {ListenOptions{Address: "127.0.0.1", CertFile: cert + "x", KeyFile: key}, false, false},
	} {
		l, secure, err := Listen(c.o)
		if (err == nil) != c.ok || secure != c.secure {
			t.Errorf("%s: secure=%v err=%v", name, secure, err)
		}
		if l != nil {
			l.Close()
		}
	}

	l, secure, err := Listen(ListenOptions{Address: "127.0.0.1", Hub: true, CertFile: cert, KeyFile: key})
	if err != nil || !secure {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	}()
	get := func(max uint16) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: max}, DisableKeepAlives: true}}
		res, err := client.Get("https://" + l.Addr().String())
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := get(tls.VersionTLS13); err != nil {
		t.Error(err)
	}
	if err := get(tls.VersionTLS11); err == nil {
		t.Error("TLS 1.1 was accepted")
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
