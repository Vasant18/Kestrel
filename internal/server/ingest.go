package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/hub"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

// answerTime is what a push may take from its first byte to its answer, longer
// than other requests. It is given only to a request with a valid token.
const answerTime = 10 * time.Minute

// upload is the body of a push. Its reads can be given an end, so that the hub
// can give up on a sender that stops.
type pushBody struct {
	io.ReadCloser
	control *http.ResponseController
}

func (b pushBody) SetReadDeadline(at time.Time) error { return b.control.SetReadDeadline(at) }

// pusher checks the token of a push. A session cookie counts for nothing here,
// and a token nowhere else.
func (s *server) pusher(w http.ResponseWriter, r *http.Request, kind string, limit int64) (t *graph.Token, gzipped, ok bool) {
	address, now := s.address(r), s.now()
	if !s.tokens.Attempt(address, now) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many failed tokens from this address; wait a minute", http.StatusTooManyRequests)
		return nil, false, false
	}
	secret, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	t, err := s.o.Hub.CheckToken(r.Context(), secret)
	if errors.Is(err, hub.ErrToken) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return nil, false, false
	}
	s.tokens.Succeeded(address)
	if err != nil {
		fail(w, err)
		return nil, false, false
	}
	// A push that is turned away here is noted like one the hub refuses.
	turnAway := func(status int, why error) {
		s.o.Hub.PushFailed(r.Context(), t, kind, why)
		http.Error(w, why.Error(), status)
	}
	switch encoding := r.Header.Get("Content-Encoding"); {
	case !isJSON(r):
		turnAway(http.StatusUnsupportedMediaType, &hub.Refused{Reason: "send application/json"})
		return nil, false, false
	case encoding != "" && encoding != "gzip":
		turnAway(http.StatusUnsupportedMediaType, &hub.Refused{Reason: "the body may be compressed with gzip only"})
		return nil, false, false
	case r.ContentLength > limit:
		turnAway(http.StatusRequestEntityTooLarge, hub.ErrTooLarge)
		return nil, false, false
	default:
		gzipped = encoding == "gzip"
	}
	// Not every writer can move its deadlines; the ones that serve can.
	control := http.NewResponseController(w)
	_ = control.SetWriteDeadline(time.Now().Add(answerTime))
	r.Body = pushBody{http.MaxBytesReader(w, r.Body, limit), control}
	return t, gzipped, true
}

func (s *server) ingestScan(w http.ResponseWriter, r *http.Request) {
	t, gzipped, ok := s.pusher(w, r, graph.PushScan, s.o.Hub.Limits().Compressed)
	if !ok {
		return
	}
	if err := s.o.Hub.IngestScan(r.Context(), t, r.Body, gzipped); err != nil {
		s.pushFailed(w, t, err)
		return
	}
	writeStatus(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (s *server) ingestAlerts(w http.ResponseWriter, r *http.Request) {
	t, gzipped, ok := s.pusher(w, r, graph.PushAlerts, s.o.Hub.Limits().AlertBytes)
	if !ok {
		return
	}
	n, err := s.o.Hub.IngestAlerts(r.Context(), t, r.Body, gzipped)
	if err != nil {
		s.pushFailed(w, t, err)
		return
	}
	writeStatus(w, http.StatusAccepted, map[string]int{"accepted": n})
}

func (s *server) pushFailed(w http.ResponseWriter, t *graph.Token, err error) {
	var refused *hub.Refused
	status := 0
	switch {
	case errors.As(err, &refused):
		status = http.StatusBadRequest
	case errors.Is(err, hub.ErrTooLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, hub.ErrSource):
		status = http.StatusForbidden
	case errors.Is(err, hub.ErrOlder):
		// The store's wrapping says nothing a sender needs.
		status, err = http.StatusConflict, hub.ErrOlder
	case errors.Is(err, hub.ErrSlow):
		status = http.StatusRequestTimeout
	case errors.Is(err, hub.ErrRate):
		status = http.StatusTooManyRequests
		w.Header().Set("Retry-After", "60")
	case errors.Is(err, hub.ErrBusy):
		status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "30")
	default:
		log.Printf("hub: a push of %s: %s", sanitize.Text(t.Source, 100), sanitize.Text(err.Error(), 500))
		http.Error(w, "the push could not be stored", http.StatusInternalServerError)
		return
	}
	log.Printf("hub: refused a push of %s: %s", sanitize.Text(t.Source, 100), sanitize.Text(err.Error(), 500))
	http.Error(w, sanitize.Text(err.Error(), 300), status)
}
