package kube

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxAuditLine = 4 << 20
	// This many unreadable lines in a row mean the file is not an audit log.
	maxBadLines = 100
)

// pollEvery is how often a followed file is looked at again, and reportEvery how
// often at most dropped lines of it are reported.
var (
	pollEvery   = time.Second
	reportEvery = time.Minute
	// auditReport tells the person who follows a log that a part of it is not
	// in the events.
	auditReport = func(message string) { log.Print("kestrel: " + message) }
)

// auditEvent is what is read of an entry. The objects of the request and of the
// answer are not named here, so they are dropped.
type auditEvent struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	ID         string `json:"auditID"`
	Stage      string `json:"stage"`
	URI        string `json:"requestURI"`
	Verb       string `json:"verb"`
	User       struct {
		Name   string   `json:"username"`
		Groups []string `json:"groups"`
	} `json:"user"`
	SourceIPs []string `json:"sourceIPs"`
	UserAgent string   `json:"userAgent"`
	Object    *struct {
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
	} `json:"objectRef"`
	Status *struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	Received string `json:"requestReceivedTimestamp"`
	Staged   string `json:"stageTimestamp"`
}

// Sessions that stay open are reported when they start as well as when they end.
var sessionResources = []string{"exec", "attach", "portforward", "proxy"}

// ParseAudit reads one line of an audit log. ok is false for a line that is not
// an event of its own: an empty one, or an earlier stage of a request.
//
// The log does not say which cluster it is of; see InCluster.
func ParseAudit(line []byte) (event model.ActivityEvent, ok bool, err error) {
	if len(strings.TrimSpace(string(line))) == 0 {
		return event, false, nil
	}
	var a auditEvent
	if json.Unmarshal(line, &a) != nil {
		return event, false, errors.New("audit log: a line is not JSON")
	}
	if a.Kind != "Event" || !strings.HasPrefix(a.APIVersion, "audit.k8s.io/") || a.Verb == "" {
		return event, false, errors.New("audit log: a line is not an audit event")
	}
	session := a.Object != nil && slices.Contains(sessionResources, a.Object.Subresource)
	switch {
	case a.Stage == "ResponseComplete" || a.Stage == "Panic":
	case a.Stage == "ResponseStarted" && session:
	default:
		return event, false, nil
	}

	short := func(s string) string { return model.Short(s, 500) }
	event = model.ActivityEvent{
		ID: model.Short(a.ID, 100), Provider: model.SourceKubernetes,
		Actor: short(a.User.Name), ActorKind: actorKind(a.User.Name), UserAgent: short(a.UserAgent),
	}
	if event.ID == "" {
		sum := sha256.Sum256(line)
		event.ID = hex.EncodeToString(sum[:16])
	}
	action := a.URI
	if i := strings.IndexByte(action, '?'); i >= 0 {
		action = action[:i] // a query may hold a token or the command that was run
	}
	if o := a.Object; o != nil && o.Resource != "" {
		action = o.Resource
		if o.Subresource != "" {
			action += "/" + o.Subresource
		}
		event.Target = short(o.Name)
		if o.Namespace != "" {
			event.Target = short(strings.TrimSuffix(o.Namespace+"/"+o.Name, "/"))
		}
	}
	event.Action = "kubernetes:" + model.Short(a.Verb, 30) + " " + model.Short(action, 200)
	for _, ip := range a.SourceIPs {
		if addr, err := netip.ParseAddr(ip); err == nil {
			event.SourceAddress = addr.String()
			break
		}
	}
	for _, stamp := range []string{a.Staged, a.Received} {
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			event.Time = t.UTC()
			break
		}
	}
	if a.Status != nil && a.Status.Code > 0 {
		succeeded := a.Status.Code < 400 && a.Stage != "Panic"
		event.Succeeded = &succeeded
	}
	if a.User.Name != "" {
		anonymous := a.User.Name == userAnonymous
		masters := slices.Contains(a.User.Groups, "system:masters")
		event.Anonymous, event.Root = &anonymous, &masters
	}
	return event, true, nil
}

func actorKind(user string) string {
	switch {
	case user == "":
		return ""
	case user == userAnonymous:
		return "anonymous"
	case strings.HasPrefix(user, accountUserPrefix):
		return model.IdentityServiceAccount
	case strings.HasPrefix(user, "system:node:"):
		return "node"
	}
	return model.IdentityUser
}

// InCluster adds what only the caller knows: which cluster the log is of. The
// actor becomes the node id of the service account or user in that cluster.
func InCluster(cluster string, e model.ActivityEvent) model.ActivityEvent {
	if cluster == "" {
		return e
	}
	e.Account = cluster
	s := &scanner{cluster: cluster}
	switch e.ActorKind {
	case model.IdentityServiceAccount:
		rest, ok := strings.CutPrefix(e.Actor, accountUserPrefix)
		namespace, name, found := strings.Cut(rest, ":")
		if ok && found && valid(namespace) && valid(name) {
			e.Actor = s.accountID(namespace, name)
		}
	case model.IdentityUser, "anonymous":
		e.Actor = s.subjectID(kindUser, e.Actor)
	}
	return e
}

// FollowAudit reads a JSON-lines audit file from its start and gives each event
// to emit. With once it returns at the end of the file. Without, it waits for
// more and follows the file through rotation until ctx ends.
func FollowAudit(ctx context.Context, path string, once bool, emit func(model.ActivityEvent) error) error {
	f, err := openLog(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()

	var (
		reader      = bufio.NewReaderSize(f, 64<<10)
		line        []byte
		tooLong     bool
		read        int64
		bad, badRow int
		unsaid      int // dropped lines that were not reported yet
		said        time.Time
		started     = time.Now()
	)
	// Without once there is no end to report them at, so they are reported as
	// they happen: at once the first time, and then now and again.
	report := func(last bool) {
		if once || unsaid == 0 || !last && !said.IsZero() && time.Since(said) < reportEvery {
			return
		}
		lines := "lines"
		if unsaid == 1 {
			lines = "line"
		}
		auditReport(fmt.Sprintf("audit log: %d %s could not be read, too long or not an audit event; what they say is missing", unsaid, lines))
		unsaid, said = 0, time.Now()
	}
	defer report(true)
	handle := func() error {
		defer func() { line, tooLong = line[:0], false }()
		var event model.ActivityEvent
		var ok bool
		err := errors.New("audit log: a line is too long")
		if !tooLong {
			event, ok, err = ParseAudit(line)
		}
		if err != nil {
			bad, badRow, unsaid = bad+1, badRow+1, unsaid+1
			// A log that is never at its end is reported on the way.
			if time.Since(started) >= reportEvery {
				report(false)
			}
			if badRow >= maxBadLines {
				return fmt.Errorf("audit log: %d lines in a row could not be read; %s does not look like an audit log", badRow, model.Short(path, 200))
			}
			return nil
		}
		badRow = 0
		if !ok {
			return nil
		}
		return emit(event)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		part, err := reader.ReadSlice('\n')
		read += int64(len(part))
		if len(line)+len(part) > maxAuditLine {
			tooLong, line = true, line[:0]
		}
		if !tooLong {
			line = append(line, part...)
		}
		switch {
		case err == nil:
			if err := handle(); err != nil {
				return err
			}
			continue
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case !errors.Is(err, io.EOF):
			return fmt.Errorf("audit log: %w", err)
		}
		if once {
			// The last line may have no newline.
			if len(line) > 0 || tooLong {
				if err := handle(); err != nil {
					return err
				}
			}
			if bad > 0 {
				return fmt.Errorf("audit log: %d lines could not be read", bad)
			}
			return nil
		}

		report(false)

		switch now, err := os.Stat(path); {
		case err != nil: // between the rename and the new file
		default:
			current, err := f.Stat()
			if err != nil {
				return fmt.Errorf("audit log: %w", err)
			}
			switch {
			case !os.SameFile(now, current):
				// The old file is read to its end before the new one is opened.
				if current.Size() > read {
					continue
				}
				next, err := openLog(path)
				if err != nil {
					break
				}
				f.Close()
				f, read, line, tooLong = next, 0, line[:0], false
				reader.Reset(f)
				continue
			case current.Size() < read: // cut off and written anew
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return fmt.Errorf("audit log: %w", err)
				}
				read, line, tooLong = 0, line[:0], false
				reader.Reset(f)
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

// openLog opens a regular file: a pipe or a device would never end.
func openLog(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("audit log: %s is not a regular file", model.Short(path, 200))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	return f, nil
}
