package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func bundleCommand() cli.Command {
	return cli.Command{
		Name:      "bundle",
		Action:    command.ActionFunc(bundleAction),
		Usage:     `bundle a certificate with intermediate certificate(s) needed for certificate path validation`,
		UsageText: `**bigfoot certificate bundle** <crt-file> <ca> <bundle-file>`,
		Description: `**bigfoot certificate bundle** bundles a certificate
		with any intermediates necessary to validate the certificate.
Both inputs must contain only PEM certificates in leaf-first order.
The command preserves every certificate and checks each direct issuer
and signature. It does not check trust, time, policy or revocation.
The result must fit the transport limit of 33 certificates and 256 KiB
including TLS framing. Use **certificate verify** with a trusted root
to validate the resulting chain.

## POSITIONAL ARGUMENTS

<crt-file>
: The path to a leaf certificate to bundle with issuing certificate(s).

<ca>
: The path to the issuing CA certificate, optionally followed by its issuers.

<bundle-file>
: The path to write the bundle.

## EXIT CODES

This command returns 0 on success and \>0 if any error occurs.

## EXAMPLES

Bundle a certificate with the intermediate certificate authority (issuer):

'''
$ bigfoot certificate bundle foo.crt intermediate-ca.crt foo-bundle.crt
'''
`,
		Flags: []cli.Flag{flags.Force},
	}
}

func bundleAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 3); err != nil {
		return err
	}

	crtFile := ctx.Args().Get(0)
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	slhMax, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	caFile := ctx.Args().Get(1)
	chainFile := ctx.Args().Get(2)
	if compositeCSRPathAliasesKey(crtFile, chainFile) || compositeCSRPathAliasesKey(caFile, chainFile) {
		return errors.New("bundle output must be distinct from both inputs")
	}
	if info, err := os.Lstat(chainFile); err == nil && !info.Mode().IsRegular() {
		return errors.New("bundle output must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return errs.FileError(err, chainFile)
	}
	var chain []*x509.Certificate
	var inputBytes int64
	for _, name := range []string{crtFile, caFile} {
		data, err := utils.ReadCompositeFile(name, composite.MaxTransportPEMBundleBytes)
		if err != nil {
			return err
		}
		inputBytes += int64(len(data))
		certs, err := decodeCertificatePEM(data)
		if err != nil {
			return errs.FileError(err, name)
		}
		chain = append(chain, certs...)
	}
	encoded, err := orderedBundle(chain, inputBytes, maxBytes, slhMax)
	if err != nil {
		return err
	}
	if err := fileutil.WriteFile(chainFile, encoded, 0600); err != nil {
		return err
	}
	ui.Printf("Your certificate has been saved in %s.\n", chainFile)
	return nil
}

// pem.Decode can skip a malformed block and continue at a later header.
// Require every non-whitespace byte to belong to one certificate.
func decodeCertificatePEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	data = bytes.TrimSpace(data)
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("expected a certificate-only PEM chain")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("invalid certificate PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
		data = bytes.TrimSpace(rest)
	}
	if len(certs) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	return certs, nil
}

func orderedBundle(chain []*x509.Certificate, inputBytes, compositeMax, slhMax int64) ([]byte, error) {
	if len(chain) < 2 || len(chain) > composite.MaxTransportCertificates {
		return nil, errors.New("invalid certificate bundle length")
	}
	ders := make([][]byte, 0, len(chain))
	seen := make(map[string]bool)
	limit := int64(composite.MaxTransportPEMBundleBytes)
	for _, cert := range chain {
		if seen[string(cert.Raw)] {
			return nil, errors.New("repeated certificate in bundle")
		}
		seen[string(cert.Raw)] = true
		if certificateHasComposite(cert) || kemSubject(cert.RawSubjectPublicKeyInfo) {
			limit = min(limit, compositeMax)
		}
		if certificateHasSLH(cert.Raw) {
			limit = min(limit, slhMax)
		}
		ders = append(ders, cert.Raw)
	}
	if err := composite.CheckTransportChain(ders); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, der := range ders {
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, err
		}
	}
	if inputBytes > limit || int64(out.Len()) > limit {
		return nil, errors.New("certificate bundle exceeds the configured input limit")
	}
	limits := utils.CompositeDERLimits(limit)
	for i, issuer := range chain[1:] {
		child := chain[i]
		profile := profileLeaf
		if child.IsCA {
			profile = profileIntermediateCA
		}
		if err := validateIssuer(issuer, profile, child.MaxPathLen); err != nil {
			return nil, err
		}
		if i == 0 && kemSubject(child.RawSubjectPublicKeyInfo) {
			if err := composite.CheckKEMIssuer(child, issuer); err != nil {
				return nil, errors.New("KEM bundle issuer does not match the certificate")
			}
		} else if err := composite.CheckMixedIssuer(child.Raw, issuer.Raw, limits); err != nil {
			return nil, errors.New("bundle issuer does not match the certificate")
		}
	}
	return out.Bytes(), nil
}
