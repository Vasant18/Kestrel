package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// Anyone who can reach the webhook can call it: the API server does not sign
// what it sends. So what one call, and all calls together, may take is bounded.
const (
	// A review holds the object and, for a change, the one before it. The API
	// server takes requests of at most 3 MiB, and writes the object back with
	// what it added to it.
	maxReview = 8 << 20
	// A review up to this size is read at once. Few larger ones are held at a
	// time, so that they can not take the memory of the others.
	smallReview    = 64 << 10
	maxLargeAtOnce = 2
	maxAtOnce      = 4
	// How long a review waits for its turn. The API server waits 5 seconds.
	turnWait = 3 * time.Second

	// What an object may hold. A decoded element takes many times the bytes it
	// was written with: "{}" is a container of hundreds of bytes.
	maxContainers = 300 // of one of the three kinds
	maxVolumes    = 500
	maxEnv        = 1000 // of one container
	maxEntries    = 500  // ports, mounts, sources of variables
	maxValues     = 200_000
)

var listLimits = map[string]int{
	"containers": maxContainers, "initcontainers": maxContainers, "ephemeralcontainers": maxContainers,
	"volumes": maxVolumes, "env": maxEnv, "envfrom": maxEntries, "ports": maxEntries, "volumemounts": maxEntries,
}

// limitOf returns how long the list under a key may be, or 0. The parser takes a
// key in any case and with letters that fold to the same, so this does too.
func limitOf(key string) int {
	for name, limit := range listLimits {
		if strings.EqualFold(name, key) {
			return limit
		}
	}
	return 0
}

// oversized reports an object with more in it than is judged. It reads the
// object a token at a time and stops at the first limit, so that looking costs
// little. An object that is not JSON is left to the parser to refuse.
func oversized(object []byte) bool {
	type level struct {
		list    bool
		key     string // under which the list is
		entries int
		atKey   bool // an object expects a key next
	}
	var (
		stack  []level
		key    string
		values int
	)
	dec := json.NewDecoder(bytes.NewReader(object))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		delim, isDelim := token.(json.Delim)
		if isDelim && (delim == '}' || delim == ']') {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if n := len(stack); n > 0 {
			top := &stack[n-1]
			if !top.list && top.atKey {
				name, _ := token.(string)
				key, top.atKey = name, false
				continue
			}
			if top.list {
				top.entries++
				if limit := limitOf(top.key); limit > 0 && top.entries > limit {
					return true
				}
			}
			top.atKey = !top.list
		}
		if values++; values > maxValues {
			return true
		}
		if isDelim {
			next := level{list: delim == '[', atKey: delim == '{'}
			if next.list {
				next.key = key
			}
			stack = append(stack, next)
			key = ""
		}
	}
}

// turn takes one of the places of a kind, waiting a little for one.
func (h *Handler) turn(ctx context.Context, places chan struct{}) bool {
	select {
	case places <- struct{}{}:
		return true
	default:
	}
	wait := time.NewTimer(h.wait)
	defer wait.Stop()
	select {
	case places <- struct{}{}:
		return true
	case <-wait.C:
	case <-ctx.Done():
	}
	return false
}

// peek reads who is asking about what from the start of a review that is not
// read whole. The API server writes both before the object.
func peek(head []byte) (uid, operation string) {
	dec := json.NewDecoder(bytes.NewReader(head))
	// next enters the object under a key, or reads the keys of the current one.
	open := func() bool {
		token, err := dec.Token()
		return err == nil && token == json.Delim('{')
	}
	skip := func() bool {
		var value json.RawMessage
		return dec.Decode(&value) == nil
	}
	if !open() {
		return "", ""
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", ""
		}
		if key != "request" {
			if !skip() {
				return "", ""
			}
			continue
		}
		if !open() {
			return "", ""
		}
		for dec.More() {
			switch key, err := dec.Token(); {
			case err != nil || key == "object" || key == "oldObject":
				return uid, operation
			case key == "uid":
				if dec.Decode(&uid) != nil {
					return "", ""
				}
			case key == "operation":
				if dec.Decode(&operation) != nil {
					return uid, ""
				}
			default:
				if !skip() {
					return uid, operation
				}
			}
		}
		return uid, operation
	}
	return "", ""
}

// unjudged answers for a review that was not looked at. In deny mode it is a
// refusal and not an error, which the failure policy of the webhook would turn
// into letting the object in.
func (h *Handler) unjudged(w http.ResponseWriter, r *http.Request, head []byte, status int, why string) {
	// The rest of the body is taken, so that the caller can read the answer.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxReview))
	uid, operation := peek(head)
	if uid == "" {
		http.Error(w, why, status)
		return
	}
	out := &response{UID: uid, Allowed: true}
	if operation == "" || operation == "CREATE" || operation == "UPDATE" {
		h.notJudged(out, status, "kestrel: "+why+", so the object was not judged")
	}
	answer(w, out)
}
