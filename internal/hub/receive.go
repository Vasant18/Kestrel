package hub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

// A push is read whole before anything is done with it, so that a sender that is
// slow, or sends nothing, holds nobody else up. It waits in a file beside the
// database and not in memory.

const (
	uploadTime = 5 * time.Minute // the longest a push may take to arrive
	maxReason  = 200
)

// ErrSlow is returned for a push that stops arriving, or comes slower than the
// least a hub waits for.
var ErrSlow = errors.New("the push arrived too slowly")

// deadliner is a body whose reads can be given an end, so that one that sends
// nothing is not waited for.
type deadliner interface{ SetReadDeadline(time.Time) error }

// claim lets one push of a kind from a token be under way at a time.
func (h *Hub) claim(t *graph.Token, kind string) (release func(), err error) {
	key := t.ID + " " + kind
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flights[key] {
		return nil, fmt.Errorf("%w: another push of this token is still arriving", ErrBusy)
	}
	select {
	case h.arriving <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	h.flights[key] = true
	return func() {
		h.mu.Lock()
		delete(h.flights, key)
		h.mu.Unlock()
		<-h.arriving
	}, nil
}

// receive writes a body of at most max bytes to a file that has no name, and
// returns it ready to be read.
func (h *Hub) receive(ctx context.Context, body io.Reader, max int64) (*os.File, error) {
	f, err := os.CreateTemp(h.spool, ".kestrel-push-*")
	if err != nil {
		return nil, fmt.Errorf("hub: keeping a push: %w", err)
	}
	// The file is gone from the directory at once, and from the disk when it is
	// closed, however the process ends.
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, fmt.Errorf("hub: keeping a push: %w", err)
	}
	if err := h.copyBody(ctx, f, body, max); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, fmt.Errorf("hub: reading a push: %w", err)
	}
	return f, nil
}

func (h *Hub) copyBody(ctx context.Context, to io.Writer, body io.Reader, max int64) error {
	// The wall clock, not h.now: this is about how long somebody waits.
	start := time.Now()
	var got int64
	// The longer a body is, the longer it may take, at the least rate.
	allowed := func() time.Time {
		wait := h.limits.UploadGrace + time.Duration(float64(got)/float64(h.limits.UploadRate)*float64(time.Second))
		return start.Add(min(wait, uploadTime))
	}
	buf := make([]byte, 64<<10)
	for {
		if d, ok := body.(deadliner); ok {
			// Not every body can be given one; the others are checked between
			// reads.
			_ = d.SetReadDeadline(allowed())
		}
		n, err := body.Read(buf)
		got += int64(n)
		if got > max {
			return ErrTooLarge
		}
		if _, werr := to.Write(buf[:n]); werr != nil {
			return fmt.Errorf("hub: keeping a push: %w", werr)
		}
		var timeout net.Error
		var tooLong interface{ Timeout() bool }
		switch {
		case err == io.EOF:
			return nil
		case errors.As(err, &timeout) && timeout.Timeout(), errors.As(err, &tooLong) && tooLong.Timeout():
			return ErrSlow
		case err != nil:
			// The cause is left out: it may quote what was sent.
			return refuse("the body did not arrive whole")
		case time.Now().After(allowed()):
			return ErrSlow
		case ctx.Err() != nil:
			return refuse("the body did not arrive whole")
		}
	}
}

// outcome notes what became of a push, so that a result that is older than what
// was sent says so until a push of the same kind gets through.
func (h *Hub) outcome(ctx context.Context, t *graph.Token, kind string, err error) {
	// The sender may have gone; what happened is still to be noted.
	ctx = context.WithoutCancel(ctx)
	if err == nil {
		err = h.store.ClearPushFailure(ctx, t.Workspace, t.Source, kind)
	} else {
		err = h.store.SetPushFailure(ctx, t.Workspace, graph.PushFailure{Source: t.Source, Kind: kind, At: h.now().UTC(), Reason: reason(err)})
	}
	if err != nil {
		h.logf("hub: noting a push of %s: %s", sanitize.Text(t.Source, 100), sanitize.Text(err.Error(), 300))
	}
}

// reason says why a push did not get through, without what was in it.
func reason(err error) string {
	var refused *Refused
	if errors.As(err, &refused) {
		return sanitize.Text(refused.Reason, maxReason)
	}
	for _, known := range []error{ErrTooLarge, ErrSource, ErrRate, ErrSlow, ErrBusy, ErrOlder} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "the hub could not store it"
}

// PushFailed notes a push that was turned away before the hub was given it. kind
// is graph.PushScan or graph.PushAlerts.
func (h *Hub) PushFailed(ctx context.Context, t *graph.Token, kind string, why error) {
	h.outcome(ctx, t, kind, why)
}
