package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/sanitize"
	"github.com/Vasant18/Kestrel/internal/server"
	"github.com/Vasant18/Kestrel/web"
)

func (a app) serve(ctx context.Context, args []string) (int, error) {
	fs := a.flags("serve")
	port := fs.Int("port", 8080, "port to listen on")
	addr := fs.String("addr", "127.0.0.1", "address to listen on")
	db := fs.String("db", defaultDB, "database file")
	rulesFile := fs.String("rules", "", rulesHelp)
	asHub := fs.Bool("hub", false, "ask for a login and take scans and alerts from others")
	cert := fs.String("tls-cert", "", "certificate file, to serve over TLS")
	key := fs.String("tls-key", "", "key file of the certificate")
	behindProxy := fs.Bool("behind-tls-proxy", false, "a proxy in front serves TLS")
	var allow list
	fs.Var(&allow, "allow-host", "another Host name the dashboard answers to; may be repeated")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if *behindProxy && !*asHub {
		return 0, errors.New("--behind-tls-proxy is for --hub")
	}
	set, err := loadRules(*rulesFile, "serve", judges, judgingRules)
	if err != nil {
		return 0, err
	}
	store, err := graph.Open(*db)
	if err != nil {
		return 0, err
	}
	defer store.Close()

	listener, secure, err := server.Listen(server.ListenOptions{
		Address: *addr, Port: *port, CertFile: *cert, KeyFile: *key, BehindTLSProxy: *behindProxy, Hub: *asHub,
	})
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	o := server.Options{Store: store, Page: web.Index, AllowHosts: allow, Rules: set, TLS: secure, BehindTLSProxy: *behindProxy}
	if *asHub {
		h, err := hub.New(hub.Options{
			Store: store,
			Judge: func(scans []model.Scan, at time.Time) *graph.Evaluation {
				_, e := graph.Judge(scans, set, at)
				return e
			},
			Log: func(format string, args ...any) {
				fmt.Fprintf(a.stderr, "kestrel: %s\n", sanitize.Text(fmt.Sprintf(format, args...), 1000))
			},
		})
		if err != nil {
			return 0, err
		}
		defer h.Close()
		users, err := h.Users(ctx)
		if err != nil {
			return 0, err
		}
		if len(users) == 0 {
			fmt.Fprintln(a.stderr, "kestrel: this hub has no users yet; add one with: kestrel user add NAME --admin")
		}
		o.Hub = h
	}
	handler, err := server.New(o)
	if err != nil {
		return 0, err
	}

	scheme := "http"
	if secure {
		scheme = "https"
	}
	fmt.Fprintf(a.stderr, "kestrel: dashboard on %s://%s\n", scheme, listener.Addr())
	if tcp, ok := listener.Addr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() && !*asHub {
		fmt.Fprintln(a.stderr, "kestrel: WARNING: this is not a loopback address and the dashboard has no login. "+
			"Anyone who can reach the port can read the findings. To browse to it by another name or address, add --allow-host.")
	}
	return exitOK, server.Serve(ctx, listener, handler)
}
