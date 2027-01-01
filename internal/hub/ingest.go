package hub

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
)

// Limits bound one push.
type Limits struct {
	Compressed      int64 // bytes of a pushed scan as sent
	Opened          int64 // and after unpacking
	Nodes           int
	Edges           int
	AlertBytes      int64 // bytes of a push of alerts, as sent and unpacked
	Alerts          int   // in one push
	AlertsPerMinute int   // of one token
	// AlertBytesPerMinute is what one token may have stored in a minute.
	AlertBytesPerMinute int64
	// A push may wait UploadGrace for its first bytes, and then has to keep up
	// UploadRate bytes a second.
	UploadGrace time.Duration
	UploadRate  int64
}

// DefaultLimits are the most a hub takes.
var DefaultLimits = Limits{
	Compressed: 64 << 20, Opened: 512 << 20, Nodes: 500_000, Edges: 2_000_000,
	AlertBytes: 8 << 20, Alerts: 1_000, AlertsPerMinute: 2_000, AlertBytesPerMinute: 8 << 20,
	UploadGrace: 10 * time.Second, UploadRate: 16 << 10,
}

const (
	maxText     = 4 << 10 // bytes of any one string
	maxList     = 10_000  // entries of a list property, and warnings
	maxElement  = 4 << 20 // bytes of one node, edge or alert
	maxBlast    = 100
	maxAlert    = 16 << 10        // bytes of one alert as it is stored
	clockSkew   = 2 * time.Minute // how far ahead of the hub a host's clock may be
	readTimeout = time.Minute     // waiting for another push to be read
)

func (l Limits) bounded() Limits {
	d := DefaultLimits
	lower := func(v *int, most int) {
		if *v <= 0 || *v > most {
			*v = most
		}
	}
	lower64 := func(v *int64, most int64) {
		if *v <= 0 || *v > most {
			*v = most
		}
	}
	lower64(&l.Compressed, d.Compressed)
	lower64(&l.Opened, d.Opened)
	lower(&l.Nodes, d.Nodes)
	lower(&l.Edges, d.Edges)
	lower64(&l.AlertBytes, d.AlertBytes)
	lower(&l.Alerts, d.Alerts)
	lower(&l.AlertsPerMinute, d.AlertsPerMinute)
	lower64(&l.AlertBytesPerMinute, d.AlertBytesPerMinute)
	if l.UploadGrace <= 0 || l.UploadGrace > d.UploadGrace {
		l.UploadGrace = d.UploadGrace
	}
	// The rate is a least: only a higher one is stricter.
	l.UploadRate = max(l.UploadRate, d.UploadRate)
	return l
}

var (
	// ErrTooLarge is returned for a push over a size or count limit.
	ErrTooLarge = errors.New("the push is over a limit")
	// ErrSource is returned for a push that speaks for another source.
	ErrSource = errors.New("the token is for another source")
	// ErrRate is returned when a token has sent too many alerts.
	ErrRate = errors.New("too many alerts from this token; try again in a minute")
	// ErrOlder is returned for a scan taken before one of the same source that
	// the hub has.
	ErrOlder = graph.ErrOlder
)

// Refused says what is wrong with a push.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return r.Reason }

func refuse(format string, args ...any) error { return &Refused{Reason: fmt.Sprintf(format, args...)} }

// Limits returns the limits in force.
func (h *Hub) Limits() Limits { return h.limits }

// IngestScan reads a scan pushed with a token, checks all of it, stores it under
// the token's workspace and asks for an evaluation. Nothing is stored unless
// everything passes, and a push that does not get through is noted for the
// source.
func (h *Hub) IngestScan(ctx context.Context, t *graph.Token, body io.Reader, gzipped bool) (err error) {
	defer func() { h.outcome(ctx, t, graph.PushScan, err) }()
	source, ok := parseSource(t.Source)
	if !ok || h.judge == nil {
		return refuse("this hub does not take scans")
	}
	release, err := h.claim(t, graph.PushScan)
	if err != nil {
		return err
	}
	defer release()
	file, err := h.receive(ctx, body, h.limits.Compressed)
	if err != nil {
		return err
	}
	defer file.Close()
	done, err := h.turn(ctx)
	if err != nil {
		return err
	}
	defer done()

	scan, err := h.readScan(source, file, gzipped)
	if err != nil {
		return err
	}
	if err := h.store.SaveNewerScan(ctx, t.Workspace, scan); err != nil {
		return err
	}
	h.Evaluate(t.Workspace)
	return nil
}

func (h *Hub) turn(ctx context.Context) (done func(), err error) {
	wait, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	select {
	case h.reading <- struct{}{}:
		return func() { <-h.reading }, nil
	case <-wait.Done():
		return nil, ErrBusy
	}
}

// bounded stops reading at the size limit, and stops one element from taking all
// of it.
type bounded struct {
	r          io.Reader
	left, item int64
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left < 0 || b.item < 0 {
		return 0, ErrTooLarge
	}
	// One byte more than allowed tells a full one from one that is too long.
	p = p[:min(int64(len(p)), b.left+1, b.item+1)]
	n, err := b.r.Read(p)
	b.left -= int64(n)
	b.item -= int64(n)
	if b.left < 0 || b.item < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// payload is one JSON object that is read a value at a time.
type payload struct {
	dec *json.Decoder
	in  *bounded
}

func open(body io.Reader, gzipped bool, compressed, opened int64) (*payload, error) {
	raw := &bounded{r: body, left: compressed, item: compressed}
	var r io.Reader = raw
	if gzipped {
		z, err := gzip.NewReader(raw)
		if err != nil {
			return nil, unreadable(err)
		}
		r = z
	} else {
		opened = min(opened, compressed)
	}
	in := &bounded{r: r, left: opened, item: maxElement}
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	return &payload{dec: dec, in: in}, nil
}

func unreadable(err error) error {
	if errors.Is(err, ErrTooLarge) {
		return ErrTooLarge
	}
	// The cause is left out: it can quote what was sent.
	return refuse("the body is not the JSON that was expected")
}

// object calls field for every key. A key given twice is refused.
func (p *payload) object(field func(key string) error) error {
	if err := p.delim('{'); err != nil {
		return err
	}
	seen := map[string]bool{}
	for p.dec.More() {
		p.in.item = maxElement
		t, err := p.dec.Token()
		if err != nil {
			return unreadable(err)
		}
		key, ok := t.(string)
		if !ok || seen[key] {
			return refuse("a field is given twice")
		}
		seen[key] = true
		if err := field(key); err != nil {
			return err
		}
	}
	return p.delim('}')
}

func (p *payload) delim(want json.Delim) error {
	t, err := p.dec.Token()
	if err != nil {
		return unreadable(err)
	}
	if t != want {
		return refuse("the body is not the JSON that was expected")
	}
	return nil
}

func (p *payload) value(v any) error {
	p.in.item = maxElement
	if err := p.dec.Decode(v); err != nil {
		return unreadable(err)
	}
	return nil
}

// array reads a list one entry at a time and stops at the limit; null is an
// empty list.
func array[T any](p *payload, limit int, each func(T) error) error {
	p.in.item = maxElement
	t, err := p.dec.Token()
	if err != nil {
		return unreadable(err)
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('[') {
		return refuse("the body is not the JSON that was expected")
	}
	for n := 0; p.dec.More(); n++ {
		if n >= limit {
			return ErrTooLarge
		}
		var v T
		if err := p.value(&v); err != nil {
			return err
		}
		if err := each(v); err != nil {
			return err
		}
	}
	return p.delim(']')
}

// end refuses anything after the object.
func (p *payload) end() error {
	p.in.item = maxElement
	switch _, err := p.dec.Token(); {
	case errors.Is(err, io.EOF):
		return nil
	case err == nil:
		return refuse("there is more after the object")
	default:
		return unreadable(err)
	}
}

func (h *Hub) readScan(source model.Source, body io.Reader, gzipped bool) (*model.Scan, error) {
	p, err := open(body, gzipped, h.limits.Compressed, h.limits.Opened)
	if err != nil {
		return nil, err
	}
	scan := &model.Scan{Warnings: []string{}}
	var claimed model.Source
	err = p.object(func(key string) error {
		switch key {
		case "source":
			return p.value(&claimed)
		case "taken_at":
			return p.value(&scan.TakenAt)
		case "complete":
			return p.value(&scan.Complete)
		case "warnings":
			return array(p, maxList, func(w string) error {
				if len(w) > maxText {
					return refuse("a warning is longer than %d bytes", maxText)
				}
				scan.Warnings = append(scan.Warnings, w)
				return nil
			})
		case "nodes":
			return array(p, h.limits.Nodes, func(n model.Node) error {
				scan.Nodes = append(scan.Nodes, n)
				return checkNode(source, n)
			})
		case "edges":
			return array(p, h.limits.Edges, func(e model.Edge) error {
				scan.Edges = append(scan.Edges, e)
				return checkEdge(source, e)
			})
		}
		return refuse("a scan has no such field")
	})
	if err == nil {
		err = p.end()
	}
	if err != nil {
		return nil, err
	}
	if claimed.Kind != source.Kind || claimed.ID != source.ID {
		return nil, ErrSource
	}
	if len(claimed.Label) > maxText {
		return nil, refuse("the label of the source is longer than %d bytes", maxText)
	}
	scan.Source = claimed
	if err := h.checkTime("taken_at", scan.TakenAt); err != nil {
		return nil, err
	}
	if scan.TakenAt.IsZero() {
		return nil, refuse("the scan has no taken_at")
	}
	// A warning is something that was not seen, whatever the sender says.
	scan.Complete = scan.Complete && len(scan.Warnings) == 0
	return scan, nil
}

func (h *Hub) checkTime(name string, t time.Time) error {
	if t.After(h.now().Add(clockSkew)) {
		return refuse("%s is in the future; check the clock of the host", name)
	}
	return nil
}

// The ids that any source may use, and the type each one stands for.
var sharedTypes = map[string]model.NodeType{
	"cve": model.NodeCVE, "data": model.NodeDataClass, "repo": model.NodeRepository,
	"image": model.NodeImage, "hostpath": model.NodeHostPath, "secret": model.NodeSecret,
}

// ownID reports whether a source may use an id: one that names a resource of its
// own kind, or one of the forms every source shares.
func ownID(source model.Source, id string) bool {
	if id == "" || len(id) > maxText || strings.ContainsFunc(id, unicode.IsControl) {
		return false
	}
	if id == model.InternetID {
		return true
	}
	head, rest, ok := strings.Cut(id, ":")
	if !ok || rest == "" {
		return false
	}
	if model.ResourceKind(id) == "" {
		_, shared := sharedTypes[head]
		return shared
	}
	return source.Owns(id)
}

// typed reports whether the node's type is the one its id names. A shared id with
// another type would change what every other source's rules find there.
func typed(n model.Node) bool {
	if n.ID == model.InternetID {
		return n.Type == model.NodeInternet
	}
	head, _, _ := strings.Cut(n.ID, ":")
	if t, ok := sharedTypes[head]; ok {
		return n.Type == t
	}
	return head == strings.ToLower(string(n.Type))
}

func checkNode(source model.Source, n model.Node) error {
	switch {
	case !model.KnownNodeType(n.Type):
		return refuse("a node has a type that is not known")
	case !ownID(source, n.ID):
		return refuse("a node has an id that a %s source can not use", source.Kind)
	case !typed(n):
		return refuse("the type of a node is not the one its id names")
	case len(n.Label) > maxText:
		return refuse("a label is longer than %d bytes", maxText)
	}
	return checkProperties(n.Properties)
}

func checkEdge(source model.Source, e model.Edge) error {
	switch {
	case !model.KnownEdgeType(e.Type):
		return refuse("an edge has a type that is not known")
	case !ownID(source, e.From) || !ownID(source, e.To):
		return refuse("an edge has an end that a %s source can not use", source.Kind)
	}
	return checkProperties(e.Properties)
}

func checkProperties(p map[string]any) error {
	if err := model.CheckProperties(p); err != nil {
		return refuse("%s", err)
	}
	for name, v := range p {
		if s, ok := v.(string); ok && len(s) > maxText {
			return refuse("property %s is longer than %d bytes", name, maxText)
		}
		list := model.Strings(p, name)
		if len(list) > maxList || slices.ContainsFunc(list, func(s string) bool { return len(s) > maxText }) {
			return refuse("property %s is too long a list", name)
		}
	}
	return nil
}

// IngestAlerts reads alerts pushed with a token and stores them. It returns how
// many there were.
func (h *Hub) IngestAlerts(ctx context.Context, t *graph.Token, body io.Reader, gzipped bool) (n int, err error) {
	defer func() { h.outcome(ctx, t, graph.PushAlerts, err) }()
	source, ok := parseSource(t.Source)
	if !ok || h.judge == nil {
		return 0, refuse("this hub does not take alerts")
	}
	release, err := h.claim(t, graph.PushAlerts)
	if err != nil {
		return 0, err
	}
	defer release()
	file, err := h.receive(ctx, body, h.limits.AlertBytes)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	done, err := h.turn(ctx)
	if err != nil {
		return 0, err
	}
	defer done()

	p, err := open(file, gzipped, h.limits.AlertBytes, h.limits.AlertBytes)
	if err != nil {
		return 0, err
	}
	var alerts []model.EnrichedAlert
	size := 0
	err = p.object(func(key string) error {
		if key != "alerts" {
			return refuse("a push of alerts has no such field")
		}
		return array(p, h.limits.Alerts, func(a model.EnrichedAlert) error {
			if err := h.checkAlert(source, &a); err != nil {
				return err
			}
			// As it will be stored.
			data, err := json.Marshal(a)
			if err != nil {
				return refuse("an alert cannot be written down")
			}
			if len(data) > maxAlert {
				return refuse("an alert is larger than %d KiB", maxAlert>>10)
			}
			size += len(data)
			alerts = append(alerts, a)
			return nil
		})
	})
	if err == nil {
		err = p.end()
	}
	if err != nil {
		return 0, err
	}
	// The room for the alerts of a workspace is shared, and a disk is not
	// endless: a token has a number and a volume it may send in a minute.
	now := h.now()
	if !h.alerts.take(t.ID, len(alerts), now) {
		return 0, ErrRate
	}
	if !h.volume.take(t.ID, size, now) {
		h.alerts.back(t.ID)
		return 0, ErrRate
	}
	for _, a := range alerts {
		if err := h.store.SaveAlert(ctx, t.Workspace, a); err != nil {
			return 0, err
		}
	}
	return len(alerts), nil
}

func (h *Hub) checkAlert(source model.Source, a *model.EnrichedAlert) error {
	if a.Source == "" {
		a.Source = source.Key()
	}
	if a.Source != source.Key() {
		return ErrSource
	}
	switch a.Severity {
	case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown:
	default:
		return refuse("an alert has a severity that is not known")
	}
	if a.RuleID == "" || len(a.BlastRadius) > maxBlast {
		return refuse("an alert has no rule_id or too long a blast radius")
	}
	texts := append([]string{a.RuleID, a.Message, a.Action}, a.BlastRadius...)
	e := a.Event
	texts = append(texts, e.Kind, e.Comm, e.Filename, e.Address, e.ContainerID, e.ContainerName)
	if err := h.checkTime("the time of an alert", e.Timestamp); err != nil {
		return err
	}
	if v := a.Activity; v != nil {
		texts = append(texts, v.ID, v.Provider, v.Account, v.Region, v.Action, v.Actor, v.ActorKind, v.SourceAddress, v.UserAgent, v.Target)
		if v.Provider != "" && v.Provider != source.Kind {
			return ErrSource
		}
		if err := h.checkTime("the time of an audit event", v.Time); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(texts, func(s string) bool { return len(s) > maxText }) {
		return refuse("a text of an alert is longer than %d bytes", maxText)
	}
	return nil
}
