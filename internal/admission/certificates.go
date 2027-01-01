package admission

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// certificates returns the certificates of a PEM file and nothing else of it.
func certificates(data []byte) ([]*x509.Certificate, []byte, error) {
	var (
		out  []*x509.Certificate
		text bytes.Buffer
	)
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, errors.New("a certificate can not be read")
		}
		out = append(out, cert)
		if err := pem.Encode(&text, &pem.Block{Type: block.Type, Bytes: block.Bytes}); err != nil {
			return nil, nil, err
		}
	}
	if len(out) == 0 {
		return nil, nil, errors.New("there is no certificate in it")
	}
	return out, text.Bytes(), nil
}

// privateKey returns the private key of a PEM file and nothing else of it.
func privateKey(data []byte) []byte {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return pem.EncodeToMemory(block)
		}
	}
	return nil
}

// checked takes what was given for the manifest apart and makes sure the
// webhook would work with it. The bundle of the authority is shown to all who
// may read the configuration of webhooks, so a key that shares a file with it
// must not come along.
func checked(ca, cert, key []byte, service string, now time.Time) (bundle, chain, private []byte, err error) {
	roots, bundle, err := certificates(ca)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the authority: %w", err)
	}
	served, chain, err := certificates(cert)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the certificate: %w", err)
	}
	private = privateKey(key)
	if _, err := tls.X509KeyPair(chain, private); err != nil {
		return nil, nil, nil, errors.New("the key is not that of the certificate")
	}
	options := x509.VerifyOptions{
		Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), DNSName: service, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, c := range roots {
		options.Roots.AddCert(c)
	}
	for _, c := range served[1:] {
		options.Intermediates.AddCert(c)
	}
	if _, err := served[0].Verify(options); err != nil {
		return nil, nil, nil, fmt.Errorf("the cluster would not accept the certificate for %s: %w", service, err)
	}
	return bundle, chain, private, nil
}
