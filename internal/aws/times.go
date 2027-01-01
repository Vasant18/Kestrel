package aws

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// parseTime reads the forms the XML services write.
func parseTime(text string) (time.Time, bool) {
	text = strings.TrimSpace(text)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, text); err == nil && t.Year() > 1990 {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// fromEpoch reads seconds since 1970, which may have a fraction.
func fromEpoch(n json.Number) (time.Time, bool) {
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsNaN(f) || f <= 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0).UTC(), true
}

// days is how many whole days lie between a time and now.
func days(since, now time.Time) int {
	return max(int(now.Sub(since)/(24*time.Hour)), 0)
}
