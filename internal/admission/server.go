package admission

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// The paths the server answers on.
const (
	ValidatePath = "/validate"
	HealthPath   = "/healthz"
)

// Server makes the HTTPS server of the webhook. The certificate is read again
// when its file changes, so that a renewed one is used without a restart.
func Server(addr, certFile, keyFile string, h http.Handler) (*http.Server, error) {
	cert := &certificate{certFile: certFile, keyFile: keyFile}
	if _, err := cert.get(nil); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(ValidatePath, h)
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return &http.Server{
		Addr: addr, Handler: mux,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert.get},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		// Each stream holds the start of a review.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 32},
	}, nil
}

// Serve answers on addr until ctx ends.
func Serve(ctx context.Context, addr, certFile, keyFile string, h http.Handler) error {
	s, err := Server(addr, certFile, keyFile, h)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("admission: %w", err)
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		wait, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Shutdown(wait)
	})
	err = s.ServeTLS(l, "", "")
	if !stop() {
		<-stopped
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("admission: %w", err)
}

type certificate struct {
	certFile, keyFile string

	mu      sync.Mutex
	changed time.Time
	pair    *tls.Certificate
}

func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(c.certFile)
	if err == nil && c.pair != nil && info.ModTime().Equal(c.changed) {
		return c.pair, nil
	}
	var pair tls.Certificate
	if err == nil {
		pair, err = tls.LoadX509KeyPair(c.certFile, c.keyFile)
	}
	switch {
	case err == nil:
		c.pair, c.changed = &pair, info.ModTime()
	case c.pair == nil:
		return nil, fmt.Errorf("admission: the certificate and key can not be read: %w", err)
	}
	// While a new pair is being written the old one is still good.
	return c.pair, nil
}
