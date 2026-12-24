package cautils

import (
	"crypto/x509"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// ACMECreateCertFlow performs an ACME transaction to get a new certificate.
func ACMECreateCertFlow(ctx *cli.Context, provisionerName string) error {
	args := ctx.Args()
	subject := args.Get(0)
	certFile, keyFile := args.Get(1), args.Get(2)

	af, err := newACMEFlow(ctx, withSubjectSANs(subject, ctx.StringSlice("san")),
		withProvisionerName(provisionerName))
	if err != nil {
		return err
	}
	roots, err := classicACMERoots(ctx)
	if err != nil {
		return err
	}
	certs, err := af.GetCertificate()
	if err != nil {
		return err
	}
	if err := verifyClassicIssuance(ctx, af.csr, certs, roots); err != nil {
		return err
	}
	for _, cert := range certs {
		if err := checkNativeTransportCertificate(cert); err != nil {
			return err
		}
	}
	if err := writeCert(certs, certFile); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certFile)

	// We won't have a private key with attestation certificates
	if af.priv != nil {
		_, err = pemutil.Serialize(af.priv, pemutil.ToFile(keyFile, 0600))
		if err != nil {
			return errors.WithStack(err)
		}
		ui.PrintSelected("Private Key", keyFile)
	} else if v := ctx.String("attestation-uri"); v != "" {
		ui.PrintSelected("Private Key", v)
	}
	return nil
}

// ACMESignCSRFlow performs an ACME transaction using an existing CSR to get a
// new certificate.
func ACMESignCSRFlow(ctx *cli.Context, csr *x509.CertificateRequest, certFile, provisionerName string) error {
	af, err := newACMEFlow(ctx, withCSR(csr), withProvisionerName(provisionerName))
	if err != nil {
		return err
	}
	roots, err := classicACMERoots(ctx)
	if err != nil {
		return err
	}
	certs, err := af.GetCertificate()
	if err != nil {
		return err
	}
	if err := verifyClassicIssuance(ctx, af.csr, certs, roots); err != nil {
		return err
	}
	for _, cert := range certs {
		if err := checkNativeTransportCertificate(cert); err != nil {
			return err
		}
	}
	if err := writeCert(certs, certFile); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certFile)
	return nil
}

// The external ACME flow uses WebPKI roots by default. An explicit
// --ca-root selects protected issuance instead, with a separate anchor.
func classicACMERoots(ctx *cli.Context) (*x509.CertPool, error) {
	if ctx.IsSet("acme") && ctx.String("root") == "" {
		return x509.SystemCertPool()
	}
	path := ctx.String("root")
	if path == "" {
		path = pki.GetRootCAPath()
	}
	return x509util.ReadCertPool(path)
}

func verifyClassicIssuance(ctx *cli.Context, csr *x509.CertificateRequest, chain []*x509.Certificate, roots *x509.CertPool) error {
	if len(chain) == 0 || roots == nil || csr == nil || csr.CheckSignature() != nil {
		return errors.New("certificate issued, invalid CSR, signing roots or chain, not installed")
	}
	if err := utils.CheckSigningLeaf(ctx, csr, chain[0]); err != nil {
		return errors.Wrap(err, "certificate issued, validation failed, not installed")
	}
	usages, err := utils.ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
	for _, cert := range chain[1:] {
		if cert == nil {
			return errors.New("missing issuer in certificate chain")
		}
		opts.Intermediates.AddCert(cert)
	}
	return errors.Wrap(utils.VerifyNativeUsages(chain[0], opts, usages), "certificate issued, path validation failed, not installed")
}
