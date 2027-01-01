// Package admission judges a pod before the cluster creates it, on the same facts
// and rules as a scan.
package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
	"github.com/Vasant18/Kestrel/internal/sanitize"
)

// Modes. Warn allows everything and says what is wrong; deny refuses what a rule
// of severity HIGH or above finds.
const (
	ModeWarn = "warn"
	ModeDeny = "deny"
)

const (
	// The API server cuts longer warnings, and shows only so much of them.
	maxWarning  = 250
	maxWarnings = 12
	maxMessage  = 2000

	reviewVersion = "admission.k8s.io/v1"
	unreadable    = "kestrel: the object could not be read, so it was not judged"
	tooLarge      = "the object holds more than is judged, or is larger than that"
)

type Options struct {
	Mode  string     // ModeWarn when empty
	Rules *rules.Set // only its posture rules marked admission are used
	// Cluster is the id of the cluster, so that exceptions that name it apply.
	Cluster string
	now     func() time.Time
}

// Handler answers AdmissionReview requests.
type Handler struct {
	deny       bool
	rules      []rules.PostureRule
	exceptions []rules.Exception
	cluster    string
	now        func() time.Time

	// The places for reviews that are worked on, and for large ones that are
	// being held.
	slots, large chan struct{}
	wait         time.Duration
}

// New makes a handler. It refuses a rule set with nothing to judge, which would
// let everything pass without a word.
func New(o Options) (*Handler, error) {
	h := &Handler{
		cluster: o.Cluster, now: o.now,
		slots: make(chan struct{}, maxAtOnce), large: make(chan struct{}, maxLargeAtOnce), wait: turnWait,
	}
	switch o.Mode {
	case "", ModeWarn:
	case ModeDeny:
		h.deny = true
	default:
		return nil, fmt.Errorf("admission: mode %q is not warn or deny", model.Short(o.Mode, 20))
	}
	if h.now == nil {
		h.now = time.Now
	}
	if o.Rules == nil {
		return nil, errors.New("admission: there are no rules")
	}
	for _, r := range o.Rules.Posture {
		if r.Admission && r.Resource == model.NodeWorkload && (r.Provider == "" || r.Provider == model.SourceKubernetes) {
			h.rules = append(h.rules, r)
		}
	}
	if len(h.rules) == 0 {
		return nil, errors.New("admission: no posture rule for workloads is marked admission: true")
	}
	slices.SortStableFunc(h.rules, func(a, b rules.PostureRule) int {
		return model.SeverityRank(b.Severity) - model.SeverityRank(a.Severity)
	})
	h.exceptions = o.Rules.Exceptions
	return h, nil
}

type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type request struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
	Old       json.RawMessage `json:"oldObject"`
	User      struct {
		Name string `json:"username"`
	} `json:"userInfo"`
}

type response struct {
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Warnings []string `json:"warnings,omitempty"`
	Status   *status  `json:"status,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeHTTP answers one review. What is not a review gets an HTTP error, and the
// failure policy of the webhook decides.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "only POST", http.StatusMethodNotAllowed)
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		http.Error(w, "the body must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	const busy = "the webhook is busy"
	head, err := io.ReadAll(io.LimitReader(r.Body, smallReview+1))
	if err != nil {
		http.Error(w, "the body could not be read", http.StatusBadRequest)
		return
	}
	body := head
	if len(head) > smallReview {
		if !h.turn(r.Context(), h.large) {
			h.unjudged(w, r, head, http.StatusTooManyRequests, busy)
			return
		}
		defer func() { <-h.large }()
		whole := bytes.NewBuffer(head)
		if _, err := whole.ReadFrom(io.LimitReader(r.Body, int64(maxReview+1-len(head)))); err != nil {
			http.Error(w, "the body could not be read", http.StatusBadRequest)
			return
		}
		if body = whole.Bytes(); len(body) > maxReview {
			h.unjudged(w, r, head, http.StatusRequestEntityTooLarge, "the review is larger than 8 MiB")
			return
		}
	}
	if !h.turn(r.Context(), h.slots) {
		h.unjudged(w, r, head, http.StatusTooManyRequests, busy)
		return
	}
	defer func() { <-h.slots }()

	var in review
	if json.Unmarshal(body, &in) != nil || in.APIVersion != reviewVersion || in.Kind != "AdmissionReview" || in.Request == nil || in.Request.UID == "" {
		http.Error(w, "the body is not an AdmissionReview of "+reviewVersion, http.StatusBadRequest)
		return
	}
	answer(w, h.judge(in.Request))
}

func answer(w http.ResponseWriter, out *response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(review{APIVersion: reviewVersion, Kind: "AdmissionReview", Response: out})
}

// notJudged says that an object was let pass unseen, or refuses it for that.
func (h *Handler) notJudged(out *response, code int, message string) {
	if h.deny {
		out.Allowed, out.Status = false, &status{Code: code, Message: message}
		return
	}
	out.Warnings = []string{message}
}

func (h *Handler) judge(in *request) *response {
	out := &response{UID: in.UID, Allowed: true}
	// Deleting and connecting create nothing.
	if in.Operation != "CREATE" && in.Operation != "UPDATE" {
		return out
	}
	if oversized(in.Object) || in.Operation == "UPDATE" && oversized(in.Old) {
		h.notJudged(out, http.StatusRequestEntityTooLarge, "kestrel: "+tooLarge+", so it was not judged")
		return out
	}
	judged, err := kube.Template(h.cluster, in.Namespace, in.User.Name, in.Object)
	switch {
	case errors.Is(err, kube.ErrNoPodTemplate):
		return out
	case err != nil:
		h.notJudged(out, http.StatusForbidden, unreadable)
		return out
	}

	// A change is refused for what it adds. Refusing every change to an object
	// that was let in before would keep its finalizers from being removed and
	// its controller from updating it.
	var before *kube.Judged
	if in.Operation == "UPDATE" {
		if old, err := kube.Template(h.cluster, in.Namespace, in.User.Name, in.Old); err == nil {
			before = &old
		}
	}

	var refused []string
	now := h.now()
	for i := range h.rules {
		r := &h.rules[i]
		if verdict, _ := graph.JudgePosture(r, judged.Node, now); verdict != graph.Fails || h.accepted(r.ID, judged.Node.ID, now) {
			continue
		}
		line := sanitize.Text(r.ID+" "+r.Severity+": "+r.Title, maxWarning-20)
		added := true
		if before != nil {
			verdict, _ := graph.JudgePosture(r, before.Node, now)
			added = verdict != graph.Fails || brings(r, before, &judged)
		}
		if h.deny && added && model.SeverityRank(r.Severity) >= model.SeverityRank(model.SeverityHigh) {
			refused = append(refused, line)
			continue
		}
		out.Warnings = append(out.Warnings, "kestrel: "+line)
	}
	if extra := len(out.Warnings) - maxWarnings; extra > 0 {
		out.Warnings = append(out.Warnings[:maxWarnings], fmt.Sprintf("kestrel: and %d more", extra))
	}
	if len(refused) > 0 {
		out.Allowed = false
		out.Status = &status{Code: http.StatusForbidden, Message: sanitize.Text(
			"kestrel refused "+judged.Node.Label+": "+strings.Join(refused, "; "), maxMessage)}
	}
	return out
}

// brings reports a thing that counts against the rule and was not there before:
// another container, mount, capability, variable or port.
func brings(r *rules.PostureRule, before, after *kube.Judged) bool {
	for _, property := range rules.PropertiesOf(r.Where) {
		// Both lists are sorted, and may be long.
		for _, thing := range after.Items[property] {
			if _, found := slices.BinarySearch(before.Items[property], thing); !found {
				return true
			}
		}
	}
	return false
}

func (h *Handler) accepted(rule, resource string, now time.Time) bool {
	return slices.ContainsFunc(h.exceptions, func(e rules.Exception) bool {
		return e.Covers(rule, resource) && !e.Expired(now)
	})
}
