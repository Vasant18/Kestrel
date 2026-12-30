package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/collector"
	"github.com/Vasant18/Kestrel/internal/dockerapi"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/notify"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sensor"
	"github.com/Vasant18/Kestrel/internal/server"
	"github.com/Vasant18/Kestrel/web"
)

const (
	defaultDB      = "./kestrel.db"
	webhookEnv     = "KESTREL_WEBHOOK"
	webhookHelp    = "URL to post to; " + webhookEnv + " keeps a token out of the process list"
	dockerHostHelp = "unix:// address of Docker (default DOCKER_HOST, then the local socket)"
)

// webhook returns nil when none is configured.
func (a app) webhook(flagValue string) (*notify.Webhook, error) {
	url := flagValue
	if url == "" {
		url = a.getenv(webhookEnv)
	}
	if url == "" {
		return nil, nil
	}
	return notify.NewWebhook(url)
}

func (a app) scan(ctx context.Context, args []string) (int, error) {
	fs := a.flags("scan")
	format := fs.String("format", "table", "output: table, json or sarif")
	db := fs.String("db", defaultDB, "database file")
	hook := fs.String("webhook", "", webhookHelp)
	rulesFile := fs.String("rules", "", "rules file (default the built-in rules)")
	trivy := fs.String("trivy", "", "Trivy program (default trivy from PATH)")
	skipCVE := fs.Bool("skip-cve", false, "do not look for vulnerabilities")
	dockerHost := fs.String("docker-host", "", dockerHostHelp)
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if *format != "table" && *format != "json" && *format != "sarif" {
		return 0, errors.New("--format must be table, json or sarif")
	}

	// Everything that can be wrong is checked before a scan that takes minutes.
	set, err := rules.Load(*rulesFile)
	if err != nil {
		return 0, err
	}
	// With nothing to judge, every scan would read as clean.
	if len(set.Static) == 0 {
		return 0, errors.New("rules: the file has no static_rules, so scan has nothing to judge")
	}
	webhook, err := a.webhook(*hook)
	if err != nil {
		return 0, err
	}
	docker, err := dockerapi.New(*dockerHost)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()

	if !*skipCVE {
		fmt.Fprintln(a.stderr, "kestrel: scanning; the first run downloads Trivy's database and can take minutes")
	}
	scan, err := collector.NewTrivy(collector.NewDocker(docker), collector.TrivyOptions{
		Path:       *trivy,
		Skip:       *skipCVE,
		DockerHost: *dockerHost,
	}).Scan(ctx)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	if err := store.SaveScan(ctx, graph.DefaultWorkspace, scan); err != nil {
		return 0, err
	}
	scans, err := store.LatestScans(ctx, graph.DefaultWorkspace)
	if err != nil {
		return 0, err
	}
	g, result := graph.Judge(scans, set, time.Now())
	if err := store.SaveEvaluation(ctx, graph.DefaultWorkspace, result); err != nil {
		return 0, err
	}
	if err := a.report(*format, g, result, docker.Host()).SendFindings(ctx, result.Findings); err != nil {
		return 0, fmt.Errorf("writing the result: %w", err)
	}

	// A clean, complete scan is not worth a message.
	open := result.Open()
	if webhook != nil && (len(open) > 0 || !result.Complete) {
		webhook.Warnings, webhook.Complete = result.Warnings, result.Complete
		if err := webhook.SendFindings(ctx, open); err != nil {
			return 0, err
		}
	}
	switch {
	case len(open) > 0:
		return exitFindings, nil
	case !result.Complete:
		return exitIncomplete, nil
	}
	return exitOK, nil
}

func (a app) report(format string, g *graph.Graph, result *graph.Evaluation, dockerHost string) model.Notifier {
	labels := map[string]string{}
	for _, n := range g.Nodes() {
		labels[n.ID] = n.Label
	}
	containers := len(g.NodesOfType(model.NodeContainer))
	switch format {
	case "json":
		return &notify.JSON{W: a.stdout, Warnings: result.Warnings, Complete: result.Complete}
	case "sarif":
		return &notify.SARIF{W: a.stdout, Labels: labels, Warnings: result.Warnings, Complete: result.Complete, Version: version}
	}
	return &notify.Terminal{W: a.stdout, Labels: labels, Warnings: result.Warnings, Complete: result.Complete,
		Docker: dockerHost, Containers: containers}
}

// sensorStore gives the sensor the little it needs from the database.
type sensorStore struct{ *graph.Store }

func (s sensorStore) Latest(ctx context.Context) (time.Time, []model.Node, []model.Edge, error) {
	scans, err := s.LatestScans(ctx, graph.DefaultWorkspace)
	if err != nil || len(scans) == 0 {
		return time.Time{}, nil, nil, err
	}
	var newest time.Time
	for _, scan := range scans {
		if scan.TakenAt.After(newest) {
			newest = scan.TakenAt
		}
	}
	g := graph.Assemble(scans)
	return newest, g.Nodes(), g.Edges(), nil
}

func (s sensorStore) SaveAlert(ctx context.Context, a model.EnrichedAlert) error {
	return s.Store.SaveAlert(ctx, graph.DefaultWorkspace, a)
}

func (a app) watch(ctx context.Context, args []string) (int, error) {
	fs := a.flags("watch")
	rulesFile := fs.String("rules", "", "rules file (default the built-in rules)")
	db := fs.String("db", defaultDB, "database file")
	hook := fs.String("webhook", "", webhookHelp)
	containersOnly := fs.Bool("containers-only", true, "report only programs started in containers")
	dockerHost := fs.String("docker-host", "", dockerHostHelp)
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	set, err := rules.Load(*rulesFile)
	if err != nil {
		return 0, err
	}
	if len(set.Runtime) == 0 {
		return 0, errors.New("rules: the file has no runtime_rules, so watch has nothing to report")
	}
	webhook, err := a.webhook(*hook)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()

	notifiers := []model.Notifier{&notify.Terminal{W: a.stdout}}
	if webhook != nil {
		notifiers = append(notifiers, webhook)
	}
	err = sensor.Run(ctx, sensor.Options{
		Rules:          set,
		Store:          sensorStore{store},
		Notifiers:      notifiers,
		ContainersOnly: *containersOnly,
		DockerHost:     *dockerHost,
		Log:            a.stderr,
	})
	return exitOK, err
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func (a app) serve(ctx context.Context, args []string) (int, error) {
	fs := a.flags("serve")
	port := fs.Int("port", 8080, "port to listen on")
	addr := fs.String("addr", "127.0.0.1", "address to listen on")
	db := fs.String("db", defaultDB, "database file")
	var allow list
	fs.Var(&allow, "allow-host", "another Host name the dashboard answers to; may be repeated")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	// An empty address would mean every interface without saying so.
	if *addr == "" {
		return 0, errors.New("--addr must not be empty")
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	handler, err := server.New(store, web.Index, allow)
	if err != nil {
		return 0, err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(*addr, strconv.Itoa(*port)))
	if err != nil {
		return 0, err
	}
	defer listener.Close()

	fmt.Fprintf(a.stderr, "kestrel: dashboard on http://%s\n", listener.Addr())
	if tcp, ok := listener.Addr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() {
		fmt.Fprintln(a.stderr, "kestrel: WARNING: this is not a loopback address and the dashboard has no login. "+
			"Anyone who can reach the port can read the findings. To browse to it by another name or address, add --allow-host.")
	}
	return exitOK, server.Serve(ctx, listener, handler)
}
