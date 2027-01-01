package admission

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultNamespace is where the webhook is installed when none is named.
const DefaultNamespace = "kestrel-system"

const (
	webhookName = "kestrel-admission"
	listenPort  = 8443
	certDays    = 365
)

// ManifestOptions say what to install.
type ManifestOptions struct {
	Image     string // of Kestrel; required
	Namespace string // DefaultNamespace when empty
	Mode      string // ModeWarn when empty
	// CA, Cert and Key are PEM. All three, or none: then a new authority and a
	// certificate of one year are made, and the authority's key is thrown away.
	CA, Cert, Key []byte
	// Args start the webhook in the image; DefaultArgs when empty.
	Args []string
}

// DefaultArgs start the webhook the way the manifest expects it: listening on
// port 8443 with the certificate in /tls.
func DefaultArgs(mode string) []string {
	return []string{"admission", "--mode", mode, "--listen", fmt.Sprintf(":%d", listenPort), "--tls-cert", "/tls/tls.crt", "--tls-key", "/tls/tls.key"}
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type object = map[string]any

type list = []any

// Manifest prints the objects that install the webhook. The webhook needs no
// right in the cluster: it is given the object it judges. The output holds the
// private key of the server.
func Manifest(o ManifestOptions) ([]byte, error) {
	if o.Namespace == "" {
		o.Namespace = DefaultNamespace
	}
	if o.Mode == "" {
		o.Mode = ModeWarn
	}
	switch {
	case o.Image == "":
		return nil, errors.New("admission: the manifest needs the image of Kestrel")
	case o.Mode != ModeWarn && o.Mode != ModeDeny:
		return nil, errors.New("admission: the mode is warn or deny")
	case !dnsLabel.MatchString(o.Namespace):
		return nil, errors.New("admission: the namespace is not a name a namespace can have")
	case o.Namespace == "kube-system":
		return nil, errors.New("admission: install the webhook in a namespace of its own")
	}
	given := 0
	for _, part := range [][]byte{o.CA, o.Cert, o.Key} {
		if len(part) > 0 {
			given++
		}
	}
	switch given {
	case 0:
		var err error
		if o.CA, o.Cert, o.Key, err = selfSigned(o.Namespace, time.Now()); err != nil {
			return nil, fmt.Errorf("admission: %w", err)
		}
	case 3:
	default:
		return nil, errors.New("admission: give the authority, the certificate and the key, or none of them")
	}
	ca, cert, key, err := checked(o.CA, o.Cert, o.Key, webhookName+"."+o.Namespace+".svc", time.Now())
	if err != nil {
		return nil, fmt.Errorf("admission: %w", err)
	}
	o.CA, o.Cert, o.Key = ca, cert, key
	if len(o.Args) == 0 {
		o.Args = DefaultArgs(o.Mode)
	}

	encode := base64.StdEncoding.EncodeToString
	named := func(extra object) object {
		m := object{"name": webhookName, "namespace": o.Namespace, "labels": object{"app.kubernetes.io/name": webhookName}}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	selector := object{"app.kubernetes.io/name": webhookName}
	probe := object{"httpGet": object{"path": HealthPath, "port": listenPort, "scheme": "HTTPS"}}
	rule := func(group string, operations list, resources ...any) object {
		return object{"apiGroups": list{group}, "apiVersions": list{"v1"}, "operations": operations, "resources": resources}
	}
	both := list{"CREATE", "UPDATE"}

	objects := []object{
		{"apiVersion": "v1", "kind": "Namespace", "metadata": object{
			"name": o.Namespace, "labels": object{"pod-security.kubernetes.io/enforce": "restricted"},
		}},
		{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": named(nil), "automountServiceAccountToken": false},
		{"apiVersion": "v1", "kind": "Secret", "metadata": named(nil), "type": "kubernetes.io/tls", "data": object{
			"tls.crt": encode(o.Cert), "tls.key": encode(o.Key),
		}},
		{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": named(nil), "spec": object{
			"replicas": 2,
			"selector": object{"matchLabels": selector},
			"template": object{
				"metadata": object{"labels": selector},
				"spec": object{
					"serviceAccountName": webhookName, "automountServiceAccountToken": false,
					"securityContext": object{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": object{"type": "RuntimeDefault"}},
					"containers": list{object{
						"name": "webhook", "image": o.Image, "args": o.Args,
						// The collector works harder as the limit comes near.
						"env":   list{object{"name": "GOMEMLIMIT", "value": "200MiB"}},
						"ports": list{object{"containerPort": listenPort}},
						"securityContext": object{
							"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": object{"drop": list{"ALL"}},
						},
						"resources": object{
							"requests": object{"cpu": "25m", "memory": "64Mi"},
							"limits":   object{"cpu": "500m", "memory": "256Mi"},
						},
						"livenessProbe": probe, "readinessProbe": probe,
						"volumeMounts": list{object{"name": "tls", "mountPath": "/tls", "readOnly": true}},
					}},
					"volumes": list{object{"name": "tls", "secret": object{"secretName": webhookName}}},
				},
			},
		}},
		{"apiVersion": "v1", "kind": "Service", "metadata": named(nil), "spec": object{
			"selector": selector, "ports": list{object{"port": 443, "targetPort": listenPort}},
		}},
		// It is called and calls nothing, and nothing else lives in the namespace.
		{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": named(nil), "spec": object{
			"podSelector": object{}, "policyTypes": list{"Ingress", "Egress"},
			"ingress": list{object{"ports": list{object{"port": listenPort, "protocol": "TCP"}}}},
		}},
		{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
			"metadata": object{"name": webhookName, "labels": object{"app.kubernetes.io/name": webhookName}},
			"webhooks": list{object{
				"name":                    "pods.admission.kestrel.dev",
				"admissionReviewVersions": list{"v1"},
				"sideEffects":             "None",
				// A webhook that is down must not stop the cluster.
				"failurePolicy":  "Ignore",
				"timeoutSeconds": 5,
				"clientConfig": object{
					"service":  object{"name": webhookName, "namespace": o.Namespace, "path": ValidatePath, "port": 443},
					"caBundle": encode(o.CA),
				},
				"namespaceSelector": object{"matchExpressions": list{object{
					"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": list{"kube-system", o.Namespace},
				}}},
				"rules": list{
					rule("", both, "pods"),
					rule("", list{"UPDATE"}, "pods/ephemeralcontainers"),
					rule("", both, "replicationcontrollers"),
					rule("apps", both, "deployments", "statefulsets", "daemonsets", "replicasets"),
					rule("batch", both, "jobs", "cronjobs"),
				},
			}},
		},
	}

	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	for _, object := range objects {
		if err := enc.Encode(object); err != nil {
			return nil, fmt.Errorf("admission: %w", err)
		}
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("admission: %w", err)
	}
	return out.Bytes(), nil
}

// selfSigned makes an authority and a certificate for the service of the webhook.
func selfSigned(namespace string, now time.Time) (ca, cert, key []byte, err error) {
	authority, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	server, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial := func() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126)) }
	first, err := serial()
	if err != nil {
		return nil, nil, nil, err
	}
	second, err := serial()
	if err != nil {
		return nil, nil, nil, err
	}
	from, to := now.Add(-time.Hour), now.AddDate(0, 0, certDays)
	name := webhookName + "." + namespace + ".svc"
	root := &x509.Certificate{
		SerialNumber: first, Subject: pkix.Name{CommonName: webhookName + " authority"},
		NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: second, Subject: pkix.Name{CommonName: name},
		NotBefore: from, NotAfter: to, DNSNames: []string{name, name + ".cluster.local"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &authority.PublicKey, authority)
	if err != nil {
		return nil, nil, nil, err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &server.PublicKey, authority)
	if err != nil {
		return nil, nil, nil, err
	}
	private, err := x509.MarshalECPrivateKey(server)
	if err != nil {
		return nil, nil, nil, err
	}
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	return block("CERTIFICATE", rootDER), block("CERTIFICATE", leafDER), block("EC PRIVATE KEY", private), nil
}
