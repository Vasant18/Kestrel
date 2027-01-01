package admission

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// post sends a body as a review and returns the status and the answer.
func post(h http.Handler, body io.Reader) (int, *response) {
	r := httptest.NewRequest(http.MethodPost, ValidatePath, body)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out review
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.Response
}

// reviewText is a review as the API server writes it, with the uid and the
// operation before the object.
func reviewText(operation, object, old string) string {
	if old == "" {
		old = "null"
	}
	return `{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1","request":{"uid":"u-1","namespace":"shop","operation":"` +
		operation + `","userInfo":{"username":"jane"},"object":` + object + `,"oldObject":` + old + `}}`
}

// said is everything an answer tells the caller.
func said(r *response) string {
	if r == nil {
		return ""
	}
	out := strings.Join(r.Warnings, "\n")
	if r.Status != nil {
		out += "\n" + r.Status.Message
	}
	return out
}

func podWith(spec string) string {
	return `{"kind":"Pod","metadata":{"name":"p"},"spec":{` + spec + `}}`
}

func many(item string, n int) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }

func TestOverLimitObjects(t *testing.T) {
	warn, deny := handler(t, Options{}), handler(t, Options{Mode: ModeDeny})
	container := `{"name":"c","image":"c:1"}`
	one := `"containers":[` + container + `]`
	tests := []struct {
		name, object string
		limit        bool
	}{
		{"many containers", podWith(`"containers":[` + many("{}", 2_000_000) + `]`), true},
		{"more containers than a pod has", podWith(`"containers":[` + many(container, maxContainers+1) + `]`), true},
		{"as many containers as are judged", podWith(`"containers":[` + many(container, maxContainers) + `]`), false},
		{"a key written another way", podWith(`"Containers":[` + many(container, maxContainers+1) + `]`), true},
		{"many init containers", podWith(one + `,"initContainers":[` + many("{}", maxContainers+1) + `]`), true},
		{"many variables", podWith(`"containers":[{"name":"c","image":"c","env":[` + many(`{"name":"A"}`, maxEnv+1) + `]}]`), true},
		{"many volumes", podWith(one + `,"volumes":[` + many("{}", maxVolumes+1) + `]`), true},
		{"many values anywhere", `{"kind":"Pod","metadata":{"name":"p","labels":{"a":[` + many("1", maxValues) + `]}},"spec":{` + one + `}}`, true},
	}
	for _, tt := range tests {
		body := reviewText("CREATE", tt.object, "")
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		code, got := post(deny, strings.NewReader(body))
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 100 {
			t.Errorf("%s: %d MiB was used for a body of %d MiB", tt.name, used, len(body)>>20)
		}
		if code != 200 || got == nil {
			t.Errorf("%s: deny: HTTP %d", tt.name, code)
			continue
		}
		if over := strings.Contains(said(got), "larger than"); over != tt.limit || tt.limit && (got.Allowed || got.UID != "u-1") {
			t.Errorf("%s: deny: allowed %v, said %q", tt.name, got.Allowed, said(got))
		}
		if code, got = post(warn, strings.NewReader(body)); code != 200 || got == nil || !got.Allowed || strings.Contains(said(got), "larger than") != tt.limit {
			t.Errorf("%s: warn: HTTP %d, said %q", tt.name, code, said(got))
		}
	}
	// The old object is held to the same.
	_, got := post(deny, strings.NewReader(reviewText("UPDATE", podWith(one), podWith(`"containers":[`+many("{}", maxContainers+1)+`]`))))
	if got == nil || got.Allowed || !strings.Contains(said(got), "larger than") {
		t.Errorf("old object: %q", said(got))
	}
}

// A body that is larger than any review of the API server is answered, so that
// the failure policy does not let the object in.
func TestBodyOverLimit(t *testing.T) {
	warn, deny := handler(t, Options{}), handler(t, Options{Mode: ModeDeny})
	big := podWith(`"containers":[{"name":"c","image":"` + strings.Repeat("a", maxReview) + `"}]`)
	for operation, allowed := range map[string]bool{"CREATE": false, "UPDATE": false, "DELETE": true} {
		code, got := post(deny, strings.NewReader(reviewText(operation, big, "")))
		if code != 200 || got == nil || got.Allowed != allowed || got.UID != "u-1" {
			t.Errorf("deny %s: HTTP %d %q", operation, code, said(got))
		}
	}
	if code, got := post(warn, strings.NewReader(reviewText("CREATE", big, ""))); code != 200 || got == nil || !got.Allowed || !strings.Contains(said(got), "larger than") {
		t.Errorf("warn: HTTP %d %q", code, said(got))
	}
	// Without a uid there is nothing to answer.
	if code, _ := post(deny, strings.NewReader(`{"x":"`+strings.Repeat("a", maxReview)+`"}`)); code != 413 {
		t.Errorf("no uid: HTTP %d", code)
	}
}

// A real change carries the object twice, with all the server writes into it.
func TestLargeUpdateIsJudged(t *testing.T) {
	deployment, err := json.Marshal(m{"kind": "Deployment", "metadata": m{"name": "d", "annotations": m{"big": strings.Repeat("a", 3<<20-4096)}},
		"spec": m{"template": m{"spec": privileged["spec"]}}})
	if err != nil {
		t.Fatal(err)
	}
	body := reviewText("UPDATE", string(deployment), string(deployment))
	code, got := post(handler(t, Options{Mode: ModeDeny}), strings.NewReader(body))
	if code != 200 || got == nil || !got.Allowed || !strings.Contains(said(got), "KUBE-WL-001") {
		t.Errorf("%d MiB: HTTP %d %q", len(body)>>20, code, said(got))
	}
}

// Only so many reviews are worked on at once. One that finds no room is
// answered by the mode, not left to the failure policy.
func TestReviewsAtOnce(t *testing.T) {
	for _, mode := range []string{ModeWarn, ModeDeny} {
		h := handler(t, Options{Mode: mode})
		h.wait = 20 * time.Millisecond
		for range maxAtOnce {
			h.slots <- struct{}{}
		}
		code, got := post(h, strings.NewReader(reviewText("CREATE", podWith(`"containers":[{"name":"c","image":"c"}]`), "")))
		if code != 200 || got == nil || got.Allowed != (mode == ModeWarn) || !strings.Contains(said(got), "busy") {
			t.Errorf("%s, full: HTTP %d %q", mode, code, said(got))
		}
		for range maxAtOnce {
			<-h.slots
		}

		// Large bodies have room of their own, so that they can not keep the
		// small ones out.
		for range maxLargeAtOnce {
			h.large <- struct{}{}
		}
		large := reviewText("CREATE", podWith(`"containers":[{"name":"c","image":"`+strings.Repeat("a", 2*smallReview)+`"}]`), "")
		if code, got = post(h, strings.NewReader(large)); code != 200 || got == nil || !strings.Contains(said(got), "busy") {
			t.Errorf("%s, large: HTTP %d %q", mode, code, said(got))
		}
		if code, got = post(h, strings.NewReader(reviewText("CREATE", podWith(`"containers":[{"name":"c","image":"c"}]`), ""))); code != 200 || got == nil || strings.Contains(said(got), "busy") {
			t.Errorf("%s, small: HTTP %d %q", mode, code, said(got))
		}
	}
}

func TestManifestLimitsMemory(t *testing.T) {
	out, err := Manifest(ManifestOptions{Image: "k:1"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("GOMEMLIMIT")) || !bytes.Contains(out, []byte("memory: 256Mi")) {
		t.Errorf("no memory limit for the runtime:\n%s", out)
	}
}

// The parser takes a key written with letters that fold to the same, such as the
// long s, so the limits have to as well.
func TestFoldedKeys(t *testing.T) {
	deny := handler(t, Options{Mode: ModeDeny})
	container := `{"name":"c","image":"c:1"}`
	for _, key := range []string{"containerſ", "CONTAINERſ", "initContainerſ"} {
		spec := `"containers":[` + container + `],"` + key + `":[` + many(container, maxContainers+1) + `]`
		_, got := post(deny, strings.NewReader(reviewText("CREATE", podWith(spec), "")))
		if got == nil || got.Allowed || !strings.Contains(said(got), "larger than") {
			t.Errorf("%q: %q", key, said(got))
		}
	}
}

// A change to an object with very many offending things costs little to compare.
// The lists here are sorted, as kube.Template gives them.
func TestComparingManyItemsIsQuick(t *testing.T) {
	things := make([]string, maxValues)
	for i := range things {
		things[i] = fmt.Sprintf("container image:1 capability-%07d", i)
	}
	judged := &kube.Judged{Items: map[string][]string{model.PropKubeAddedCaps: things}}
	rule := &rules.PostureRule{Where: []rules.Condition{{Property: model.PropKubeAddedCaps}}}
	// Looking through the whole list for each thing takes minutes at this size.
	start := time.Now()
	if brings(rule, judged, judged) {
		t.Error("nothing was added")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("%d things took %s", len(things), took)
	}
	more := &kube.Judged{Items: map[string][]string{model.PropKubeAddedCaps: append(slices.Clone(things), "z")}}
	if !brings(rule, judged, more) {
		t.Error("one thing was added")
	}
}
