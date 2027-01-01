package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Vasant18/Kestrel/internal/admission"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// admission runs the webhook a cluster asks before it creates a pod, or prints
// what installs it.
func (a app) admission(ctx context.Context, args []string) (int, error) {
	fs := a.flags("admission")
	mode := fs.String("mode", admission.ModeWarn, "warn: allow everything and say what is wrong; deny: refuse what a rule of severity HIGH or above finds")
	listen := fs.String("listen", ":8443", "address to listen on")
	cert := fs.String("tls-cert", "", "certificate file; required, as a cluster calls a webhook over TLS only")
	key := fs.String("tls-key", "", "key file of the certificate")
	cluster := fs.String("cluster", "", "id of the cluster, so that exceptions for its resources apply")
	rulesFile := fs.String("rules", "", rulesHelp)
	manifest := fs.Bool("manifest", false, "print what installs the webhook in a cluster, with the key of its certificate, and stop")
	image := fs.String("image", "", "with --manifest: the image of Kestrel to run")
	namespace := fs.String("namespace", admission.DefaultNamespace, "with --manifest: where to install it")
	ca := fs.String("tls-ca", "", "with --manifest: the authority of --tls-cert (default a new authority and a certificate of one year)")
	if err := parse(fs, args); err != nil {
		return 0, err
	}

	if *manifest {
		if *rulesFile != "" {
			return 0, errors.New("the manifest runs the built-in rules; to use a file, mount it in the deployment and add --rules there")
		}
		o := admission.ManifestOptions{Image: *image, Namespace: *namespace, Mode: *mode}
		// One file may hold the certificate and its key.
		for _, f := range []struct {
			path string
			into *[]byte
		}{{*ca, &o.CA}, {*cert, &o.Cert}, {*key, &o.Key}} {
			if f.path == "" {
				continue
			}
			data, err := os.ReadFile(f.path)
			if err != nil {
				return 0, fmt.Errorf("the certificate: %w", err)
			}
			*f.into = data
		}
		if *cluster != "" {
			o.Args = append(admission.DefaultArgs(*mode), "--cluster", *cluster)
		}
		out, err := admission.Manifest(o)
		if err != nil {
			return 0, err
		}
		fmt.Fprintln(a.stderr, "kestrel: this holds the private key of the webhook; treat it as a secret")
		_, err = a.stdout.Write(out)
		return exitOK, err
	}

	if *image != "" || *ca != "" {
		return 0, errors.New("--image and --tls-ca are for --manifest")
	}
	if *cert == "" || *key == "" {
		return 0, errors.New("the webhook needs --tls-cert and --tls-key")
	}
	set, err := rules.Load(*rulesFile)
	if err != nil {
		return 0, err
	}
	h, err := admission.New(admission.Options{Mode: *mode, Rules: set, Cluster: *cluster})
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stderr, "kestrel: admission webhook in mode %s\n", *mode)
	return exitOK, admission.Serve(ctx, *listen, *cert, *key, h)
}
