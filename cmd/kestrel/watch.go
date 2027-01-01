package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/activity"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/notify"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sensor"
)

// alertStore gives watching the little it needs from the database.
type alertStore struct{ *graph.Store }

func (s alertStore) Latest(ctx context.Context) (time.Time, []model.Node, []model.Edge, error) {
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

func (s alertStore) SaveAlert(ctx context.Context, a model.EnrichedAlert) error {
	return s.Store.SaveAlert(ctx, graph.DefaultWorkspace, a)
}

// hubNotifier sends alerts to a hub.
type hubNotifier struct{ *hub.Client }

func (h hubNotifier) SendFindings(context.Context, []model.Finding) error {
	return errors.New("a hub judges scans itself; findings are not sent to it")
}

func (h hubNotifier) SendAlert(ctx context.Context, a model.EnrichedAlert) error {
	return h.PushAlerts(ctx, []model.EnrichedAlert{a})
}

// watch without a source looks at the kernel of this machine. No login of a
// cloud or a cluster is looked for unless the source is named.
func (a app) watch(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		i := slices.IndexFunc(providers, func(p provider) bool { return p.name == args[0] })
		if i < 0 {
			// Not echoed: a misplaced argument may be a webhook URL.
			return 0, errors.New("watch does not know that source; it is one of " + providerNames() + ", or none for this machine")
		}
		if providers[i].name == model.SourceKubernetes {
			return a.watchCluster(ctx, args[1:])
		}
		return a.watchCloud(ctx, providers[i], args[1:])
	}
	fs := a.flags("watch")
	rulesFile := fs.String("rules", "", rulesHelp)
	db := fs.String("db", defaultDB, "database file")
	hook := fs.String("webhook", "", webhookHelp)
	hubs := addHubFlags(fs)
	containersOnly := fs.Bool("containers-only", true, "report only what happens in containers")
	dockerHost := fs.String("docker-host", "", dockerHostHelp)
	var kill list
	fs.Var(&kill, "kill", "end the container process that matches this rule; may be repeated")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	set, err := loadRules(*rulesFile, "watch", func(s *rules.Set) bool { return len(s.Runtime) > 0 }, "runtime_rules")
	if err != nil {
		return 0, err
	}
	notifiers, err := a.alertNotifiers(*hook, hubs)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	return exitOK, sensor.Run(ctx, sensor.Options{
		Rules:          set,
		Store:          alertStore{store},
		Notifiers:      notifiers,
		ContainersOnly: *containersOnly,
		DockerHost:     *dockerHost,
		KillRules:      kill,
		Log:            a.stderr,
	})
}

func (a app) alertNotifiers(hook string, hubs hubFlags) ([]model.Notifier, error) {
	notifiers := []model.Notifier{&notify.Terminal{W: a.stdout}}
	webhook, err := a.webhook(hook)
	if err != nil {
		return nil, err
	}
	if webhook != nil {
		notifiers = append(notifiers, webhook)
	}
	client, err := hubs.client(a)
	if err != nil {
		return nil, err
	}
	if client != nil {
		notifiers = append(notifiers, hubNotifier{client})
	}
	return notifiers, nil
}

// watching has the flags all audit logs share.
type watching struct {
	rules, db, hook *string
	hubs            hubFlags
	once            *bool
}

func addWatching(fs *flag.FlagSet) watching {
	return watching{
		rules: fs.String("rules", "", rulesHelp),
		db:    fs.String("db", defaultDB, "database file"),
		hook:  fs.String("webhook", "", webhookHelp),
		hubs:  addHubFlags(fs),
		once:  fs.Bool("once", false, "read what is there and stop; exits 1 when there were alerts"),
	}
}

// run judges one audit log. open is called when all that can be wrong with the
// flags has been checked, and returns the source key the log belongs to and what
// reads it.
func (w watching) run(ctx context.Context, a app, open func(*graph.Store) (string, judging, error)) (int, error) {
	set, err := loadRules(*w.rules, "watch", func(s *rules.Set) bool { return len(s.Activity) > 0 }, "activity_rules")
	if err != nil {
		return 0, err
	}
	notifiers, err := a.alertNotifiers(*w.hook, w.hubs)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*w.db)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	key, judge, err := open(store)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stderr, "kestrel: reading the audit log of %s\n", clean(key))
	result, err := judge(ctx, activity.Options{
		Rules: set,
		Load: func(ctx context.Context) (string, error) {
			return store.Cursor(ctx, graph.DefaultWorkspace, key, "activity")
		},
		Save: func(ctx context.Context, state string) error {
			return store.SetCursor(ctx, graph.DefaultWorkspace, key, "activity", state)
		},
		Once:      *w.once,
		Store:     alertStore{store},
		Notifiers: notifiers,
		Source:    key,
		Log:       a.stderr,
	})
	if err != nil {
		return 0, err
	}
	if !*w.once {
		return exitOK, nil
	}
	if ctx.Err() != nil {
		return 0, ctx.Err() // cut short, so the log was not read to its end
	}
	fmt.Fprintf(a.stderr, "kestrel: %s, %s\n", plural(result.Events, "event"), plural(result.Alerts, "alert"))
	switch {
	case result.Alerts > 0:
		return exitFindings, nil
	case result.Incomplete:
		return exitIncomplete, nil
	}
	return exitOK, nil
}

// judging reads a log and raises alerts, until it ends or ctx does.
type judging func(context.Context, activity.Options) (activity.Result, error)

func (a app) watchCloud(ctx context.Context, p provider, args []string) (int, error) {
	fs := a.flags("watch " + p.name)
	w := addWatching(fs)
	every := fs.Duration("every", activity.DefaultEvery, "time between reads")
	open := p.add(a, fs, false)
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if *every < time.Minute {
		return 0, errors.New("--every must be a minute or more")
	}
	return w.run(ctx, a, func(*graph.Store) (string, judging, error) {
		accounts, err := open(ctx)
		if err != nil {
			return "", nil, err
		}
		log, ok := accounts[0].(logged)
		if !ok {
			return "", nil, errors.New("this source has no audit log that Kestrel can read")
		}
		fmt.Fprintf(a.stderr, "kestrel: signed in with %s\n", clean(log.Credential()))
		return log.Source().Key(), func(ctx context.Context, o activity.Options) (activity.Result, error) {
			o.Read, o.Every = log.Events, *every
			return activity.Run(ctx, o)
		}, nil
	})
}

func (a app) watchCluster(ctx context.Context, args []string) (int, error) {
	fs := a.flags("watch kubernetes")
	w := addWatching(fs)
	file := fs.String("audit-log", "", "audit log of the API server, one JSON event a line")
	cluster := fs.String("cluster", "", "id of the cluster (default the one in the database, when there is one)")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if *file == "" {
		return 0, errors.New("watch kubernetes needs --audit-log FILE")
	}
	return w.run(ctx, a, func(store *graph.Store) (string, judging, error) {
		id := *cluster
		if id == "" {
			scans, err := store.LatestScans(ctx, graph.DefaultWorkspace)
			if err != nil {
				return "", nil, err
			}
			for _, s := range scans {
				if s.Source.Kind != model.SourceKubernetes {
					continue
				}
				if id != "" {
					return "", nil, errors.New("the database has more than one cluster; say with --cluster which one the log is of")
				}
				id = s.Source.ID
			}
			if id == "" {
				return "", nil, errors.New("the database has no cluster; run kestrel scan kubernetes first, or give --cluster")
			}
		}
		return model.Source{Kind: model.SourceKubernetes, ID: id}.Key(), func(ctx context.Context, o activity.Options) (activity.Result, error) {
			result, err := activity.Follow(ctx, o, func(ctx context.Context, emit func(model.ActivityEvent) error) error {
				return kube.FollowAudit(ctx, *file, *w.once, func(e model.ActivityEvent) error {
					return emit(kube.InCluster(id, e))
				})
			})
			// Lines that can not be read do not take away what the others said.
			if err != nil && *w.once && result.Incomplete && result.Events > 0 && !errors.Is(err, activity.ErrUndelivered) {
				fmt.Fprintf(a.stderr, "kestrel: warning: %s\n", clean(err.Error()))
				err = nil
			}
			return result, err
		}, nil
	})
}
