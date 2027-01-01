package aws

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The requests and signatures below are the ones AWS publishes: four cases of the
// Signature Version 4 test suite, as botocore carries it, and the four examples of
// the S3 page on header authentication. The keys are AWS's documented examples.
func TestSignatureVectors(t *testing.T) {
	const suiteSecret = "wJalrXUtnFEMI/K7MDENG" + "+bPxRfiCYEXAMPLEKEY"
	const s3Secret = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"
	suite := keys{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: suiteSecret}
	s3 := keys{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: s3Secret}
	suiteTime := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	s3Time := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name, method, url, body string
		header                  map[string]string
		keys                    keys
		service                 string
		at                      time.Time
		signature               string
	}{
		{"get-vanilla", "GET", "https://example.amazonaws.com/", "", nil, suite, "service", suiteTime,
			"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"get-vanilla-query-order-key-case", "GET", "https://example.amazonaws.com/?Param2=value2&Param1=value1", "", nil, suite, "service", suiteTime,
			"b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"post-vanilla", "POST", "https://example.amazonaws.com/", "", nil, suite, "service", suiteTime,
			"5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{"post-x-www-form-urlencoded", "POST", "https://example.amazonaws.com/", "Param1=value1",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, suite, "service", suiteTime,
			"ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"},
		{"s3 get object with a range", "GET", "https://examplebucket.s3.amazonaws.com/test.txt", "",
			map[string]string{"Range": "bytes=0-9"}, s3, "s3", s3Time,
			"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"s3 put object", "PUT", "https://examplebucket.s3.amazonaws.com/test%24file.text", "Welcome to Amazon S3.",
			map[string]string{"Date": "Fri, 24 May 2013 00:00:00 GMT", "X-Amz-Storage-Class": "REDUCED_REDUNDANCY"}, s3, "s3", s3Time,
			"98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
		{"s3 get bucket lifecycle", "GET", "https://examplebucket.s3.amazonaws.com/?lifecycle", "", nil, s3, "s3", s3Time,
			"fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
		{"s3 list objects", "GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", "", nil, s3, "s3", s3Time,
			"34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	}
	for _, tt := range tests {
		var body io.Reader
		if tt.body != "" {
			body = strings.NewReader(tt.body)
		}
		r, err := http.NewRequest(tt.method, tt.url, body)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range tt.header {
			r.Header.Set(k, v)
		}
		if err := signRequest(r, tt.keys, "us-east-1", tt.service, tt.at); err != nil {
			t.Fatal(err)
		}
		_, got, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		if got != tt.signature {
			t.Errorf("%s: signature %s, want %s\n%s", tt.name, got, tt.signature, r.Header.Get("Authorization"))
		}
	}
}

func TestSessionTokenIsSigned(t *testing.T) {
	r, _ := http.NewRequest("POST", "https://sts.us-east-1.amazonaws.com/", bytes.NewReader([]byte("Action=x")))
	k := keys{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "not-a-" + "secret", SessionToken: "session-" + "token"}
	if err := signRequest(r, k, "us-east-1", "sts", time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	auth := r.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=host;x-amz-date;x-amz-security-token,") {
		t.Errorf("signed headers: %s", auth)
	}
	if r.Header.Get("X-Amz-Security-Token") != "session-token" {
		t.Error("the token was not sent")
	}
}

func TestCanonicalPath(t *testing.T) {
	tests := []struct{ url, service, want string }{
		{"https://h/", "lambda", "/"},
		{"https://h/a%3Ab", "lambda", "/a%253Ab"},
		{"https://h/a/./b/../c", "eks", "/a/c"},
		{"https://h/a//b", "eks", "/a/b"},
		{"https://h/detector/", "guardduty", "/detector/"},
		{"https://h/bucket/a//b/../c%20d", "s3", "/bucket/a//b/../c%20d"},
	}
	for _, tt := range tests {
		r, err := http.NewRequest("GET", tt.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalPath(r.URL, tt.service); got != tt.want {
			t.Errorf("%s for %s: %s, want %s", tt.url, tt.service, got, tt.want)
		}
	}
}
