package admission

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

// issue makes a certificate for name, signed by parent or by itself.
func issue(t *testing.T, name string, ca bool, until time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: until, IsCA: ca, BasicConstraintsValid: true,
	}
	if ca {
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.DNSNames, template.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
}

func field(t *testing.T, manifest []byte, name string) string {
	t.Helper()
	found := regexp.MustCompile(regexp.QuoteMeta(name) + `: "?([A-Za-z0-9+/=]+)`).FindSubmatch(manifest)
	if found == nil {
		t.Fatalf("no %s in the manifest", name)
	}
	out, err := base64.StdEncoding.DecodeString(string(found[1]))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// What is given to the manifest ends up where all who can read the webhook's
// configuration see it, so only certificates go there.
func TestManifestCertificates(t *testing.T) {
	const service = "kestrel-admission.kestrel-system.svc"
	later, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	root, rootKey, rootPEM, rootKeyPEM := issue(t, "root", true, later, nil, nil)
	middle, middleKey, middlePEM, _ := issue(t, "middle", true, later, root, rootKey)
	_, _, leafPEM, leafKey := issue(t, service, false, later, root, rootKey)
	_, _, deepPEM, deepKey := issue(t, service, false, later, middle, middleKey)
	_, _, otherPEM, otherKey := issue(t, "other.example.com", false, later, root, rootKey)
	_, _, oldPEM, oldKey := issue(t, service, false, past, root, rootKey)
	_, _, strangerPEM, _ := issue(t, "stranger", true, later, nil, nil)
	join := func(parts ...[]byte) []byte {
		return []byte(strings.Join(func() []string {
			var out []string
			for _, p := range parts {
				out = append(out, string(p))
			}
			return out
		}(), ""))
	}
	text := []byte("Bag Attributes: a comment\n")

	// A file without a certificate is refused for that, whichever it is.
	for name, o := range map[string]ManifestOptions{
		"authority":   {Image: "k:1", CA: rootKeyPEM, Cert: leafPEM, Key: leafKey},
		"certificate": {Image: "k:1", CA: rootPEM, Cert: leafKey, Key: leafKey},
	} {
		if _, err := Manifest(o); err == nil || !strings.Contains(err.Error(), "no certificate") {
			t.Errorf("%s without one: %v", name, err)
		}
	}

	for _, tt := range []struct {
		name          string
		ca, cert, key []byte
		ok            bool
	}{
		{"a pair and its authority", rootPEM, leafPEM, leafKey, true},
		{"the authority's key beside it", join(text, rootPEM, rootKeyPEM), leafPEM, leafKey, true},
		{"certificate and key in one file", rootPEM, join(leafPEM, leafKey), join(leafPEM, leafKey), true},
		{"a chain through another authority", rootPEM, join(deepPEM, middlePEM), deepKey, true},
		{"an authority that is not one", []byte("x"), leafPEM, leafKey, false},
		{"a key as the authority", rootKeyPEM, leafPEM, leafKey, false},
		{"a certificate block of nonsense", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), leafPEM, leafKey, false},
		{"not a certificate", rootPEM, []byte("y"), leafKey, false},
		{"not a key", rootPEM, leafPEM, []byte("z"), false},
		{"the key of another", rootPEM, leafPEM, otherKey, false},
		{"for another name", rootPEM, otherPEM, otherKey, false},
		{"expired", rootPEM, oldPEM, oldKey, false},
		{"signed by another", strangerPEM, leafPEM, leafKey, false},
		{"the chain left out", rootPEM, deepPEM, deepKey, false},
	} {
		out, err := Manifest(ManifestOptions{Image: "k:1", CA: tt.ca, Cert: tt.cert, Key: tt.key})
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if err != nil {
			if strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("%s: %v", tt.name, err)
			}
			continue
		}
		bundle, cert, key := field(t, out, "caBundle"), field(t, out, "tls.crt"), field(t, out, "tls.key")
		if strings.Contains(bundle+cert, "PRIVATE KEY") || strings.Contains(bundle+cert+key, "Bag") || !strings.Contains(bundle, "CERTIFICATE") {
			t.Errorf("%s: the bundle or the certificate holds more than certificates", tt.name)
		}
		if !strings.Contains(key, "PRIVATE KEY") || strings.Contains(key, "CERTIFICATE") {
			t.Errorf("%s: the key is not the key alone", tt.name)
		}
	}
}
