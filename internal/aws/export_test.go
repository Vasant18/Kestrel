package aws

import (
	"net/http"
	"time"
)

// SignForTest signs a request that a test sends to an emulator to put an account
// into it. The collector itself has no way to send such a request.
func SignForTest(r *http.Request, id, secret, region, service string) error {
	return signRequest(r, keys{AccessKeyID: id, SecretAccessKey: secret}, region, service, time.Now())
}
