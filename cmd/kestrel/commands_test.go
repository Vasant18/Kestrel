package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/activity"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

const password = "a long enough passphrase"

// scanned makes a database with one scan in it: a container that is exposed and
// holds a secret, which is TOXIC-003.
func scanned(t *testing.T) string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "k.db")
	got := kestrel(t, nil, "scan", "--skip-cve", "--db", db, "--docker-host", fakeDocker(t, container(true)))
	if got.code != exitFindings {
		t.Fatalf("scan: %+v", got)
	}
	return db
}

// scannedSource is the key of the source that was scanned. It is made from the id
// of the engine and does not hold it.
func scannedSource(t *testing.T, db string) string {
	t.Helper()
	store, err := graph.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	scans, err := store.LatestScans(context.Background(), graph.DefaultWorkspace)
	if err != nil || len(scans) != 1 {
		t.Fatalf("%d scans, %v", len(scans), err)
	}
	return scans[0].Source.Key()
}

func file(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFindingsShowsTheLastScan(t *testing.T) {
	db := scanned(t)
	for name, c := range map[string]struct {
		args []string
		code int
		want bool // TOXIC-003 is shown
	}{
		"all":              {nil, exitFindings, true},
		"rule":             {[]string{"--rule", "TOXIC-003"}, exitFindings, true},
		"another rule":     {[]string{"--rule", "TOXIC-001"}, exitIncomplete, false},
		"source":           {[]string{"--source", scannedSource(t, db)}, exitFindings, true},
		"another source":   {[]string{"--source", "docker:engine-2"}, exitIncomplete, false},
		"resource":         {[]string{"--resource", "WEB"}, exitFindings, true},
		"another resource": {[]string{"--resource", "nothing-like-it"}, exitIncomplete, false},
		"severity":         {[]string{"--severity", "critical", "--rule", "TOXIC-003"}, exitIncomplete, false},
	} {
		got := kestrel(t, nil, append([]string{"findings", "--db", db}, c.args...)...)
		if got.code != c.code || strings.Contains(got.stdout, "TOXIC-003") != c.want {
			t.Errorf("%s: %+v", name, got)
		}
		if left := strings.Contains(got.stdout, "left out by the filters"); left == c.want && name != "all" && name != "source" && name != "resource" && name != "rule" {
			t.Errorf("%s: does not say that findings were left out: %s", name, got.stdout)
		}
	}
	for name, args := range map[string][]string{
		"no such database": {"findings", "--db", filepath.Join(t.TempDir(), "none.db")},
		"no scan there":    {"findings", "--db", db, "--workspace", "other"},
		"source form":      {"findings", "--db", db, "--source", "engine-1"},
		"severity name":    {"findings", "--db", db, "--severity", "awful"},
	} {
		if got := kestrel(t, nil, args...); got.code != exitError || got.stdout != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A command that only reads leaves nothing behind when the path is wrong.
	none := filepath.Join(t.TempDir(), "none.db")
	kestrel(t, nil, "findings", "--db", none)
	kestrel(t, nil, "report", "--framework", "soc2", "--db", none)
	if _, err := os.Stat(none); err == nil {
		t.Error("a database was made by a command that only reads")
	}
}

func TestReport(t *testing.T) {
	db := scanned(t)
	names := kestrel(t, nil, "report", "--list")
	if names.code != exitOK || !strings.Contains(names.stdout, "soc2") {
		t.Fatalf("%+v", names)
	}
	for _, line := range strings.Split(strings.TrimSpace(names.stdout), "\n") {
		id, _, _ := strings.Cut(line, " ")
		got := kestrel(t, nil, "report", "--framework", id, "--db", db)
		if got.code != exitOK || !strings.Contains(strings.ToLower(got.stdout), "not covered") {
			t.Errorf("%s: %+v", id, got)
		}
	}
	got := kestrel(t, nil, "report", "--framework", "soc2", "--db", db, "--format", "csv")
	if rows, err := csv.NewReader(strings.NewReader(got.stdout)).ReadAll(); err != nil || len(rows) < 2 {
		t.Errorf("csv: %v, %d rows", err, len(rows))
	}
	got = kestrel(t, nil, "report", "--framework", "soc2", "--db", db, "--format", "json")
	if !json.Valid([]byte(got.stdout)) {
		t.Errorf("json: %s", got.stdout)
	}
	for name, args := range map[string][]string{
		"no framework":      {"report", "--db", db},
		"unknown framework": {"report", "--db", db, "--framework", "nope"},
		"format":            {"report", "--db", db, "--framework", "soc2", "--format", "sarif"},
		"no scan":           {"report", "--db", db, "--framework", "soc2", "--workspace", "other"},
	} {
		if got := kestrel(t, nil, args...); got.code != exitError || got.stdout != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestRulesListAndCheck(t *testing.T) {
	got := kestrel(t, nil, "rules")
	if got.code != exitOK || !strings.Contains(got.stdout, "TOXIC-001") || !strings.Contains(got.stdout, "PATH-001") {
		t.Errorf("%+v", got)
	}
	var all []map[string]any
	if got = kestrel(t, nil, "rules", "--format", "json"); json.Unmarshal([]byte(got.stdout), &all) != nil || len(all) == 0 {
		t.Errorf("%+v", got)
	}
	good := file(t, "good.yaml", "static_rules:\n  - {id: A, severity: HIGH, title: t, conditions: {is_root: true}}\n")
	if got = kestrel(t, nil, "rules", "--check", good); got.code != exitOK || !strings.Contains(got.stdout, "1 rule ") {
		t.Errorf("%+v", got)
	}
	bad := file(t, "bad.yaml", "posture_rules:\n  - {id: A, severity: HIGH, title: t, resource: BUCKET, fail_when: [{property: no_such_thing, is: true}]}\n")
	if got = kestrel(t, nil, "rules", "--check", bad); got.code != exitError || got.stdout != "" {
		t.Errorf("%+v", got)
	}
}

func TestPermissionsNeedNoLogin(t *testing.T) {
	for _, p := range providers {
		role := kestrel(t, nil, "permissions", p.name)
		table := kestrel(t, nil, "permissions", p.name, "--list")
		if role.code != exitOK || role.stderr != "" || len(role.stdout) < 100 {
			t.Errorf("%s: %+v", p.name, role)
		}
		if table.code != exitOK || strings.Count(table.stdout, "needs ") < 10 {
			t.Errorf("%s: %+v", p.name, table)
		}
	}
	for _, args := range [][]string{{"permissions"}, {"permissions", canary}, {"permissions", "--list"}} {
		if got := kestrel(t, nil, args...); got.code != exitError || strings.Contains(got.stderr, canary) {
			t.Errorf("%v: %+v", args, got)
		}
	}
}

// A scan, a watch or a report that names no provider looks for no login of one,
// however many the environment offers.
func TestNoProviderIsUsedUnlessItIsNamed(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	trap := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.URL.Path)
	}))
	defer trap.Close()
	config := file(t, "config", "apiVersion: v1\nkind: Config\ncurrent-context: t\ncontexts: [{name: t, context: {cluster: c, user: u}}]\n"+
		"clusters: [{name: c, cluster: {server: 'https://cluster.example'}}]\nusers: [{name: u, user: {token: "+canary+"}}]\n")
	env := map[string]string{
		"KUBECONFIG": config, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": canary, "AWS_PROFILE": "work",
		"AZURE_CLIENT_ID": "x", "AZURE_CLIENT_SECRET": canary, "AZURE_TENANT_ID": "x", "AZURE_SUBSCRIPTION_ID": "x",
		"GOOGLE_APPLICATION_CREDENTIALS": config, "GOOGLE_CLOUD_PROJECT": "x",
	}
	read := map[string]bool{}
	a := app{endpoint: trap.URL, getenv: func(k string) string { read[k] = true; return env[k] }}
	db := filepath.Join(t.TempDir(), "k.db")
	docker := fakeDocker(t, container(true))
	for _, args := range [][]string{
		{"scan", "--skip-cve", "--db", db, "--docker-host", docker},
		{"scan", "docker", "--skip-cve", "--db", db, "--docker-host", docker},
		{"findings", "--db", db},
		{"report", "--framework", "soc2", "--db", db},
		{"rules"},
		{"permissions", "aws"},
		{"user", "list", "--db", db},
	} {
		if got := kestrelIn(t, a, args...); got.code == exitError {
			t.Errorf("%v: %+v", args, got)
		}
	}
	// Watching this machine needs root, so it is stopped by a mistake it finds late.
	if got := kestrelIn(t, a, "watch", "--db", db, "--docker-host", docker, "--kill", "NOPE"); got.code != exitError || !strings.Contains(got.stderr, "NOPE") {
		t.Errorf("watch: %+v", got)
	}
	for k := range env {
		if read[k] {
			t.Errorf("%s was read", k)
		}
	}
	if len(asked) > 0 {
		t.Errorf("a provider was asked: %q", asked)
	}
	// The same trap does catch a scan that names the provider.
	kestrelIn(t, a, "scan", "kubernetes", "--db", db)
	if len(asked) == 0 || !read["KUBECONFIG"] {
		t.Error("the trap catches nothing")
	}
}

// cluster is an API server with nothing in it but itself. It returns the server and
// a kubeconfig for it.
func cluster(t *testing.T) (a app, config string) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the cluster was sent a %s", r.Method)
		}
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"gitVersion":"v1.33.1"}`)
		case "/.well-known/openid-configuration":
			io.WriteString(w, `{"issuer":"https://oidc.example.com/id/ABC"}`)
		case "/api/v1/namespaces", "/api/v1/namespaces/kube-system":
			ns := `{"metadata":{"name":"kube-system","uid":"11111111-2222-3333-4444-555555555555"}}`
			if strings.HasSuffix(r.URL.Path, "namespaces") {
				ns = `{"kind":"List","apiVersion":"v1","metadata":{},"items":[` + ns + `]}`
			}
			io.WriteString(w, ns)
		default:
			kind, version := "List", "v1"
			if strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList") {
				kind, version = "PartialObjectMetadataList", "meta.k8s.io/v1"
			}
			fmt.Fprintf(w, `{"kind":%q,"apiVersion":%q,"metadata":{},"items":[]}`, kind, version)
		}
	}))
	t.Cleanup(s.Close)
	return app{endpoint: s.URL}, file(t, "config", "apiVersion: v1\nkind: Config\ncurrent-context: t\ncontexts: [{name: t, context: {cluster: c, user: u}}]\n"+
		"clusters: [{name: c, cluster: {server: 'https://cluster.example'}}]\nusers: [{name: u, user: {token: "+canary+"}}]\n")
}

const clusterKey = "kubernetes:11111111-2222-3333-4444-555555555555"

func TestScanKubernetesNextToDocker(t *testing.T) {
	db := scanned(t)
	a, config := cluster(t)
	got := kestrelIn(t, a, "scan", "kubernetes", "--skip-cve", "--db", db, "--kubeconfig", config)
	if got.code == exitError || strings.Contains(got.stdout+got.stderr, canary) {
		t.Fatalf("%+v", got)
	}
	// The finding of the other source is counted and not repeated.
	if strings.Contains(got.stdout, "TOXIC-003") || !strings.Contains(got.stdout, "more finding") {
		t.Errorf("%s", got.stdout)
	}
	if got = kestrel(t, nil, "findings", "--db", db); !strings.Contains(got.stdout, "TOXIC-003") {
		t.Errorf("the scan of one source lost the findings of another: %s", got.stdout)
	}
}

func TestSourcesAreRefused(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	for name, args := range map[string][]string{
		"unknown source":         {"scan", canary},
		"image without a name":   {"scan", "image"},
		"image then a flag":      {"scan", "image", "--skip-cve"},
		"code without a place":   {"scan", "code", "--db", db},
		"two ways to choose az":  {"scan", "azure", "--subscription", "x", "--all-subscriptions", "--db", db},
		"two ways to choose gcp": {"scan", "gcp", "--project", "x", "--all-projects", "--db", db},
		"unknown to watch":       {"watch", canary},
		"no audit log":           {"watch", "kubernetes", "--db", db},
		"no cluster known":       {"watch", "kubernetes", "--db", db, "--audit-log", "x"},
		"every":                  {"watch", "aws", "--every", "1s", "--db", db},
		"token file, no hub":     {"scan", "--hub-token-file", "x", "--db", db},
		"hub without a token":    {"scan", "--hub", "https://hub.example", "--db", db},
		"proxy without a hub":    {"serve", "--behind-tls-proxy", "--db", db},
	} {
		got := kestrel(t, nil, args...)
		if got.code != exitError || got.stderr == "" || strings.Contains(got.stderr, canary) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for _, s := range sources {
		if got := kestrel(t, nil, "scan", s.name, "-h"); got.code != exitOK || !strings.Contains(got.stderr, "-fail-on") {
			t.Errorf("%s: %+v", s.name, got)
		}
	}
}

func auditLine(id string, at time.Time, code int) string {
	return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":%q,"stage":"ResponseComplete","verb":"get",`+
		`"user":{"username":"system:serviceaccount:shop:web"},"requestURI":"/api/v1/namespaces/shop/secrets/db",`+
		`"stageTimestamp":%q,"objectRef":{"resource":"secrets","namespace":"shop","name":"db"},"responseStatus":{"code":%d},`+
		`"responseObject":{"data":%q}}`+"\n", id, at.UTC().Format(time.RFC3339Nano), code, canary)
}

const secretReads = `activity_rules:
  - {id: READS, severity: HIGH, title: "A secret was read", provider: kubernetes, actions: ["kubernetes:get secrets"], where: [{field: succeeded, is: true}]}
`

func TestWatchKubernetesOnce(t *testing.T) {
	now := time.Now()
	rules := file(t, "r.yaml", secretReads)
	db := filepath.Join(t.TempDir(), "k.db")
	watch := func(log string, more ...string) result {
		return kestrel(t, nil, append([]string{"watch", "kubernetes", "--once", "--db", db, "--rules", rules, "--audit-log", log}, more...)...)
	}
	refused := file(t, "a.log", auditLine("1", now, 403))
	if got := kestrel(t, nil, "watch", "kubernetes", "--once", "--db", filepath.Join(t.TempDir(), "k.db"), "--rules", rules, "--audit-log", refused, "--cluster", "c1"); got.code != exitOK {
		t.Errorf("nothing matched: %+v", got)
	}
	read := file(t, "b.log", auditLine("old", now.Add(-48*time.Hour), 200)+auditLine("2", now, 200))
	got := watch(read, "--cluster", "c1")
	// The whole file is judged, however old it is.
	if got.code != exitFindings || !strings.Contains(got.stderr, "2 events, 2 alerts") || strings.Contains(got.stdout+got.stderr, canary) {
		t.Errorf("a secret was read: %+v", got)
	}
	// The same file again: the event was reported already.
	if got := watch(read, "--cluster", "c1"); got.code != exitOK {
		t.Errorf("reported twice: %+v", got)
	}
	broken := file(t, "c.log", "{not json\n"+auditLine("3", now, 403))
	if got := watch(broken, "--cluster", "c1"); got.code != exitIncomplete {
		t.Errorf("a line could not be read: %+v", got)
	}
	if got := watch(filepath.Join(t.TempDir(), "none.log"), "--cluster", "c1"); got.code != exitError {
		t.Errorf("no file: %+v", got)
	}

	store, err := graph.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	alerts, err := store.Alerts(context.Background(), graph.DefaultWorkspace, 10)
	if err != nil || len(alerts) != 2 || alerts[0].Source != "kubernetes:c1" || alerts[0].Activity == nil || alerts[0].Activity.Account != "c1" {
		t.Errorf("%v %+v", err, alerts)
	}
}

// An unreadable line is only a warning, an alert that did not arrive is not.
func TestWatchKubernetesOnceSaysThatAlertsWait(t *testing.T) {
	url, sent := receiver(t, http.StatusInternalServerError)
	log := file(t, "a.log", "{not json\n"+auditLine("1", time.Now(), 200))
	got := kestrel(t, nil, "watch", "kubernetes", "--once", "--db", filepath.Join(t.TempDir(), "k.db"),
		"--rules", file(t, "r.yaml", secretReads), "--audit-log", log, "--cluster", "c1", "--webhook", url)
	if got.code != exitError || !strings.Contains(got.stderr, "wait to be delivered") || strings.Contains(got.stdout+got.stderr, canary) {
		t.Errorf("%+v", got)
	}
	if len(sent()) == 0 {
		t.Error("nothing was sent")
	}
}

func TestWatchKubernetesTakesTheClusterThatWasScanned(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	a, config := cluster(t)
	if got := kestrelIn(t, a, "scan", "kubernetes", "--skip-cve", "--db", db, "--kubeconfig", config); got.code == exitError {
		t.Fatalf("%+v", got)
	}
	log := file(t, "a.log", auditLine("1", time.Now(), 200))
	got := kestrel(t, nil, "watch", "kubernetes", "--once", "--db", db, "--rules", file(t, "r.yaml", secretReads), "--audit-log", log)
	if got.code != exitFindings || !strings.Contains(got.stderr, clusterKey) {
		t.Errorf("%+v", got)
	}
}

func TestAuditFileIsFollowed(t *testing.T) {
	now := time.Now()
	path := file(t, "a.log", auditLine("1", now, 200))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errs safeBuffer
	a := app{stdin: strings.NewReader(""), stdout: &out, stderr: &errs, getenv: func(string) string { return "" }, home: t.TempDir()}
	ended := make(chan int, 1)
	go func() {
		ended <- a.run(ctx, []string{"watch", "kubernetes", "--cluster", "c1", "--audit-log", path,
			"--rules", file(t, "r.yaml", secretReads), "--db", filepath.Join(t.TempDir(), "k.db")})
	}()
	alerts := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); strings.Count(out.String(), "A secret was read") < n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("want %d alerts: %s%s", n, out.String(), errs.String())
			}
		}
	}
	alerts(1)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	io.WriteString(f, auditLine("2", now, 200))
	alerts(2)
	cancel()
	if code := <-ended; code != exitOK {
		t.Errorf("stopping is the normal end, and it gave %d: %s", code, errs.String())
	}
}

func TestWatchIsRefusedBeforeAnythingIsOpened(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	for name, args := range map[string][]string{
		"no such source":      {canary},
		"no audit log":        {"kubernetes"},
		"no cluster is known": {"kubernetes", "--audit-log", file(t, "a.log", "")},
		"too often":           {"aws", "--every", "10s"},
		"rules of no use":     {"kubernetes", "--audit-log", "x", "--rules", file(t, "r.yaml", "runtime_rules: []\n")},
	} {
		got := kestrel(t, nil, append(append([]string{"watch"}, args...), "--db", db)...)
		if got.code != exitError || got.stderr == "" || strings.Contains(got.stderr, canary) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestUsersAndTokens(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	with := func(in string, args ...string) result {
		return kestrelIn(t, app{stdin: strings.NewReader(in)}, append(args, "--db", db)...)
	}
	for name, c := range map[string]struct {
		in   string
		args []string
	}{
		"no action":             {"", []string{"user"}},
		"no name":               {"", []string{"user", "add"}},
		"no role":               {password + "\n", []string{"user", "add", "ana"}},
		"both roles":            {password + "\n", []string{"user", "add", "ana", "--admin", "--workspace", "a"}},
		"short password":        {"short\n", []string{"user", "add", "ana", "--admin"}},
		"no password":           {"", []string{"user", "add", "ana", "--admin"}},
		"password of no one":    {password + "\n", []string{"user", "password", "nobody"}},
		"removing no one":       {"", []string{"user", "remove", "nobody"}},
		"token without source":  {"", []string{"token", "create"}},
		"token of a wrong kind": {"", []string{"token", "create", "--source", "nope:1"}},
		"token days":            {"", []string{"token", "create", "--source", "docker:1", "--days", "-1"}},
		"revoking nothing":      {"", []string{"token", "revoke", "nope"}},
	} {
		got := with(c.in, c.args...)
		if got.code != exitError || got.stdout != "" || strings.Contains(got.stderr, password) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := with(password+"\n", "user", "add", "ana", "--admin"); got.code != exitOK || strings.Contains(got.stdout+got.stderr, password) {
		t.Fatalf("%+v", got)
	}
	if got := with(password+"\n", "user", "add", "bo", "--workspace", "shop", "--workspace", "lab"); got.code != exitOK {
		t.Fatalf("%+v", got)
	}
	if got := with("", "user", "role", "bo", "--workspace", "lab"); got.code != exitOK {
		t.Fatalf("%+v", got)
	}
	list := with("", "user", "list").stdout
	if !regexp.MustCompile(`(?m)^ana +admin$`).MatchString(list) || !regexp.MustCompile(`(?m)^bo +viewer:lab$`).MatchString(list) {
		t.Errorf("%s", list)
	}
	with("", "user", "remove", "bo")
	if list = with("", "user", "list").stdout; strings.Contains(list, "bo ") {
		t.Errorf("%s", list)
	}

	made := with("", "token", "create", "--source", "docker:engine-1", "--days", "30")
	secret := strings.TrimSpace(made.stdout)
	if made.code != exitOK || secret == "" || strings.Contains(made.stderr, secret) {
		t.Fatalf("%+v", made)
	}
	tokens := with("", "token", "list").stdout
	if !strings.Contains(tokens, "docker:engine-1") || !strings.Contains(tokens, "ends 20") || strings.Contains(tokens, secret) {
		t.Errorf("%s", tokens)
	}
	id, _, _ := strings.Cut(tokens, " ")
	if got := with("", "token", "revoke", id); got.code != exitOK {
		t.Errorf("%+v", got)
	}
}

// startHub serves a hub on a free port and returns its address.
func startHub(t *testing.T, db string) string {
	t.Helper()
	var errs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	a := app{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &errs, getenv: func(string) string { return "" }}
	go func() { done <- a.run(ctx, []string{"serve", "--hub", "--port", "0", "--db", db}) }()
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != exitOK {
			t.Errorf("hub: exit %d: %s", code, errs.String())
		}
	})
	listening := regexp.MustCompile(`dashboard on (http://\S+)\n`)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if m := listening.FindStringSubmatch(errs.String()); m != nil {
			return m[1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hub does not listen: %s", errs.String())
		}
	}
}

func TestScanSendsToAHub(t *testing.T) {
	hubDB := filepath.Join(t.TempDir(), "hub.db")
	made := kestrel(t, nil, "token", "create", "--db", hubDB, "--source", scannedSource(t, scanned(t)), "--workspace", "shop")
	token := strings.TrimSpace(made.stdout)
	address := startHub(t, hubDB)

	db := filepath.Join(t.TempDir(), "k.db")
	args := []string{"scan", "--skip-cve", "--db", db, "--docker-host", fakeDocker(t, container(true)), "--hub", address}
	got := kestrel(t, map[string]string{tokenEnv: token}, args...)
	if got.code != exitFindings || !strings.Contains(got.stdout, "sent to the hub") || strings.Contains(got.stdout+got.stderr, token) {
		t.Fatalf("%+v", got)
	}
	got = kestrel(t, nil, append(args, "--hub-token-file", file(t, "token", token+"\n"))...)
	if got.code != exitFindings {
		t.Errorf("token file: %+v", got)
	}
	// The hub judges soon after a push.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		got = kestrel(t, nil, "findings", "--db", hubDB, "--workspace", "shop")
		if strings.Contains(got.stdout, "TOXIC-003") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hub has no finding: %+v", got)
		}
	}
	if raw, _ := os.ReadFile(hubDB); bytes.Contains(raw, []byte(canary)) || bytes.Contains(raw, []byte(token)) {
		t.Error("a secret is in the hub's database")
	}

	// A hub that refuses fails the run, and the local result is still there.
	other := kestrel(t, nil, "token", "create", "--db", hubDB, "--source", "docker:engine-2", "--workspace", "shop")
	wrong := strings.TrimSpace(other.stdout)
	db = filepath.Join(t.TempDir(), "k.db")
	args[3] = db
	got = kestrel(t, map[string]string{tokenEnv: wrong}, args...)
	if got.code != exitError || !strings.Contains(got.stderr, "did not reach the hub") || !strings.Contains(got.stdout, "TOXIC-003") || strings.Contains(got.stderr, wrong) {
		t.Errorf("%+v", got)
	}
	if got = kestrel(t, nil, "findings", "--db", db); got.code != exitFindings {
		t.Errorf("%+v", got)
	}
}

func TestOneFailedTargetDoesNotHideTheOthers(t *testing.T) {
	good := model.Source{Kind: model.SourceKubernetes, ID: "good", Label: "good"}
	saved := sources
	defer func() { sources = saved }()
	sources = append([]source{}, saved...)
	sources = append(sources, source{name: "two", add: func(app, *flag.FlagSet) opener {
		return func(context.Context, string) ([]target, error) {
			return []target{{Collector: unreadable{err: fmt.Errorf("bad one: refused")}}, {Collector: fixed{&model.Scan{Source: good, TakenAt: time.Now(), Complete: true}}}}, nil
		}
	}})
	db := filepath.Join(t.TempDir(), "k.db")
	got := kestrel(t, nil, "scan", "two", "--db", db)
	if got.code != exitError || !strings.Contains(got.stderr, "bad one: refused") || !strings.Contains(got.stdout, "good") {
		t.Errorf("%+v", got)
	}
}

type fixed struct{ scan *model.Scan }

func (f fixed) Scan(context.Context) (*model.Scan, error) { return f.scan, nil }

func newRefusingServer(t *testing.T, asked *int) string {
	t.Helper()
	var mu sync.Mutex
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		*asked++
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// An accepted finding is shown with its reason and does not fail a build.
func TestAcceptedFindingsDoNotFailAScan(t *testing.T) {
	const text = `static_rules:
  - {id: EXPOSED, severity: HIGH, title: t, conditions: {internet_exposed: true}}
exceptions:
  - {rule: EXPOSED, resource: "%s", reason: "a demo"}
`
	docker := fakeDocker(t, container(true))
	for resource, want := range map[string]int{"*": exitIncomplete, "nothing-like-it": exitFindings} {
		got := kestrel(t, nil, scanArgs(t, docker, "--rules", file(t, "r.yaml", fmt.Sprintf(text, resource)))...)
		if got.code != want || strings.Contains(got.stdout, "a demo") != (want == exitIncomplete) {
			t.Errorf("%s: %+v", resource, got)
		}
	}
}

func TestCutsAreOfWhatIsShown(t *testing.T) {
	cuts := []graph.Cut{
		{Type: "RUNS_AS", FromLabel: "a", ToLabel: "b", Findings: []string{"X:1", "X:2", "X:3"}},
		{Type: "RUNS_AS", FromLabel: "c", ToLabel: "d", Findings: []string{"X:3"}},
	}
	got := cutsFor(cuts, []model.Finding{{ID: "X:1"}, {ID: "X:2"}})
	if len(got) != 1 || got[0].From != "a" || got[0].Ends != 2 {
		t.Errorf("%+v", got)
	}
}

// A run that was stopped did not read the log to its end, so it is not a clean one.
func TestAStoppedWatchIsNotClean(t *testing.T) {
	var out, errs bytes.Buffer
	a := app{stdout: &out, stderr: &errs, getenv: func(string) string { return "" }, home: t.TempDir()}
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	w := addWatching(fs)
	if err := fs.Parse([]string{"--once", "--db", filepath.Join(t.TempDir(), "k.db")}); err != nil {
		t.Fatal(err)
	}
	for _, stopped := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		_, err := w.run(ctx, a, func(*graph.Store) (string, judging, error) {
			return "kubernetes:c1", func(context.Context, activity.Options) (activity.Result, error) {
				if stopped {
					cancel()
				}
				return activity.Result{}, nil
			}, nil
		})
		cancel()
		if (err != nil) != stopped {
			t.Errorf("stopped %v: %v", stopped, err)
		}
	}
}

func TestForget(t *testing.T) {
	db := scanned(t)
	key := scannedSource(t, db)
	a, config := cluster(t)
	if got := kestrelIn(t, a, "scan", "kubernetes", "--skip-cve", "--db", db, "--kubeconfig", config); got.code == exitError {
		t.Fatalf("%+v", got)
	}
	for name, args := range map[string][]string{
		"no source":         {},
		"a flag first":      {"--db", db},
		"not a source":      {"https://hooks.example/" + canary},
		"never scanned":     {"aws:111122223333", "--db", db},
		"another workspace": {key, "--db", db, "--workspace", "other"},
		"no database":       {key, "--db", filepath.Join(t.TempDir(), "none.db")},
	} {
		got := kestrel(t, nil, append([]string{"forget"}, args...)...)
		if got.code != exitError || got.stdout != "" || strings.Contains(got.stderr, canary) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := kestrel(t, nil, "findings", "--db", db); !strings.Contains(got.stdout, "TOXIC-003") {
		t.Fatalf("a refused forget changed something: %+v", got)
	}

	got := kestrel(t, nil, "forget", key, "--db", db)
	if got.code != exitOK || !strings.Contains(got.stdout, key) || !strings.Contains(got.stdout, "1 source left") {
		t.Errorf("%+v", got)
	}
	if got := kestrel(t, nil, "findings", "--db", db); got.code == exitError || strings.Contains(got.stdout, "TOXIC-003") {
		t.Errorf("the findings of a source that is gone stay: %+v", got)
	}
	// With nothing left, nothing is known: that is not a clean result.
	if got := kestrel(t, nil, "forget", clusterKey, "--db", db); got.code != exitOK {
		t.Errorf("%+v", got)
	}
	if got := kestrel(t, nil, "findings", "--db", db); got.code == exitOK {
		t.Errorf("an empty database reads as clean: %+v", got)
	}
}

// The id is what findings --source and forget take, so the scan has to say it.
func TestScanNamesTheSource(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	got := kestrel(t, nil, "scan", "--skip-cve", "--db", db, "--docker-host", fakeDocker(t, container(true)))
	if want := "(" + scannedSource(t, db) + "): 1 container"; !strings.Contains(got.stdout+got.stderr, want) {
		t.Errorf("no %q in %+v", want, got)
	}
}

func TestOutputHoldsNoControlCharacters(t *testing.T) {
	got := kestrel(t, nil, "rules", "--check", "no\x1b[2J.yaml")
	if got.code != exitError || strings.Contains(got.stderr, "\x1b") || !strings.Contains(got.stderr, "no?[2J") {
		t.Errorf("exit %d, stderr %q", got.code, got.stderr)
	}
	set := file(t, "rules.yaml", `static_rules: [{id: X, severity: LOW, title: "t\e[2J", conditions: {is_root: true}, fix: f}]`)
	got = kestrel(t, nil, "rules", "--rules", set)
	if got.code != exitOK || strings.Contains(got.stdout, "\x1b") || !strings.Contains(got.stdout, "t?[2J") {
		t.Errorf("exit %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
	}
}

func TestNamesFromOutsideAreCleanedOnTheWayOut(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	store, err := graph.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	source := model.Source{Kind: model.SourceKubernetes, ID: "c\x1b[2J"}
	err = store.SaveScan(context.Background(), graph.DefaultWorkspace, &model.Scan{Source: source, TakenAt: time.Now(), Complete: true})
	store.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := kestrel(t, nil, "forget", source.Key(), "--db", db)
	if got.code != exitOK || !strings.Contains(got.stdout, "c?[2J") || strings.Contains(got.stdout, "\x1b") {
		t.Errorf("%q %q", got.stdout, got.stderr)
	}

	// Enough unreadable lines end the read with an error that names the file.
	log := filepath.Join(t.TempDir(), "a‮.log")
	if err := os.WriteFile(log, []byte(auditLine("1", time.Now(), 403)+strings.Repeat("{\n", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	got = kestrel(t, nil, "watch", "kubernetes", "--once", "--db", db, "--audit-log", log, "--cluster", source.ID)
	if got.code != exitIncomplete || !strings.Contains(got.stderr, "audit log of kubernetes:c?[2J") ||
		!strings.Contains(got.stderr, "a?.log") || strings.ContainsAny(got.stdout+got.stderr, "\x1b‮") {
		t.Errorf("exit %d, stderr %q", got.code, got.stderr)
	}
}
