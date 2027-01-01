package classify

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
)

// Classes of data.
const (
	PaymentCard = "payment-card"
	SSN         = "us-social-security-number"
	IBAN        = "iban"
	Email       = "email-address"
	Phone       = "phone-number"
	PrivateKey  = "private-key"
	Credential  = "credential"
	HealthCode  = "health-record"
)

// ClassSeverity says how bad a leak of the class is, as a severity.
var ClassSeverity = map[string]string{
	PaymentCard: "CRITICAL", SSN: "CRITICAL", PrivateKey: "CRITICAL", Credential: "CRITICAL",
	HealthCode: "HIGH", IBAN: "HIGH", Email: "MEDIUM", Phone: "MEDIUM",
}

type detector struct {
	class string
	re    *regexp.Regexp
	valid func([]byte) bool // nil accepts every match
	near  *regexp.Regexp    // must be somewhere in the sample, as words splits it
	least int               // distinct hits that make a class
}

var detectors = []detector{
	{class: PaymentCard, re: regexp.MustCompile(`\b[2-6]\d{3}[ -]?\d{4,6}[ -]?\d{4,5}(?:[ -]?\d{1,4})?\b`), valid: card, least: 3},
	{class: SSN, re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), valid: ssn, near: regexp.MustCompile(`(?i)\b(ssn|ss number|social[ -]?security)`), least: 3},
	{class: IBAN, re: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), valid: iban, least: 3},
	{class: Email, re: regexp.MustCompile(`\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,4}\.[A-Za-z]{2,24}\b`), least: 10},
	{class: Phone, re: regexp.MustCompile(`(?:\+\d{1,3}[ .-]?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,3}|\(\d{3}\) ?\d{3}-\d{4}|\b\d{3}-\d{3}-\d{4}\b)`), near: regexp.MustCompile(`(?i)(phone|\bmobile|\btel\b|\bcell)`), least: 10},
	{class: PrivateKey, re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`), least: 1},
	{class: Credential, re: regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|sk-[A-Za-z0-9_-]{32,}|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[A-Za-z0-9_-]{35})`), least: 1},
	{class: HealthCode, re: regexp.MustCompile(`\b[A-TV-Z]\d{2}\.\d{1,4}\b`), near: regexp.MustCompile(`(?i)(icd[ -]?10|diagnos|patient)`), least: 5},
}

// Hit is one class of data found in a sample.
type Hit struct {
	Class string
	Count int // distinct values
}

// Sample returns the classes with enough distinct hits. The sample is not kept.
func Sample(data []byte) []Hit {
	var out []Hit
	var spaced []byte // data as words splits it, once a detector needs it
	for _, d := range detectors {
		if d.near != nil {
			if spaced == nil {
				spaced = words(data)
			}
			if !d.near.Match(spaced) {
				continue
			}
		}
		seen := map[string]bool{}
		for _, m := range d.re.FindAll(data, 100_000) {
			if d.valid == nil || d.valid(m) {
				seen[string(m)] = true
			}
		}
		if len(seen) >= d.least {
			out = append(out, Hit{Class: d.class, Count: len(seen)})
		}
	}
	return out
}

// words returns the sample with a space wherever a name puts one word against
// the next: "_", a change from small to capital letters, the end of a run of
// capitals, and between letters and digits. So "userSsn", "customer_ssn" and
// "SSNValue" hold the word "ssn", and "className" does not.
func words(data []byte) []byte {
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	out := make([]byte, 0, len(data)+len(data)/4)
	for i, c := range data {
		if c == '_' {
			out = append(out, ' ')
			continue
		}
		if i > 0 {
			before := data[i-1]
			switch {
			case upper(c) && (lower(before) || digit(before)),
				upper(c) && upper(before) && i+1 < len(data) && lower(data[i+1]),
				digit(c) && (lower(before) || upper(before)),
				(lower(c) || upper(c)) && digit(before):
				out = append(out, ' ')
			}
		}
		out = append(out, c)
	}
	return out
}

// Readable reports whether a sample is text that can be searched.
func Readable(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), 8192)], 0) < 0
}

func digits(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, b)
}

// card also refuses numbers of a few repeated digits, such as the test number
// 4111 1111 1111 1111, which are no one's card.
func card(m []byte) bool {
	d := digits(m)
	if len(d) < 13 || len(d) > 19 || !issuer(d) || len(slices.Compact(slices.Clone(d))) < 4 {
		return false
	}
	sum := 0
	for i := range d {
		n := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}

// issuer checks the first digits and the length against the large card networks.
func issuer(d []byte) bool {
	head, _ := strconv.Atoi(string(d[:4]))
	switch {
	case d[0] == '4':
		return len(d) == 13 || len(d) == 16 || len(d) == 19
	case head >= 5100 && head <= 5599, head >= 2221 && head <= 2720:
		return len(d) == 16
	case head/100 == 34, head/100 == 37:
		return len(d) == 15
	case head == 6011, head/100 == 65, head >= 6440 && head <= 6499, head >= 3528 && head <= 3589:
		return len(d) == 16
	}
	return false
}

func ssn(m []byte) bool {
	area, _ := strconv.Atoi(string(m[:3]))
	return area != 0 && area != 666 && area < 900 && string(m[4:6]) != "00" && string(m[7:]) != "0000"
}

func iban(m []byte) bool {
	b := bytes.ReplaceAll(m, []byte(" "), nil)
	if len(b) < 15 || len(b) > 34 {
		return false
	}
	rest := 0
	for _, c := range append(slices.Clone(b[4:]), b[:4]...) {
		if c >= 'A' {
			rest = (rest*100 + int(c-'A') + 10) % 97
		} else {
			rest = (rest*10 + int(c-'0')) % 97
		}
	}
	return rest == 1
}
