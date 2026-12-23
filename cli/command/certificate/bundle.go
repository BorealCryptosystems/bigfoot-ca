package certificate

import (
	"crypto/x509"
	"encoding/pem"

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

## POSITIONAL ARGUMENTS

<crt-file>
: The path to a leaf certificate to bundle with issuing certificate(s).

<ca>
: The path to the Certificate Authority issuing certificate.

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
	crtBytes, err := readCertificateInputWithSLHLimit(crtFile, maxBytes, slhMax)
	if err != nil {
		return errs.FileError(err, crtFile)
	}
	crtBlock, _ := pem.Decode(crtBytes)
	if crtBlock == nil {
		return errors.Errorf("could not parse certificate file '%s'", crtFile)
	}

	caFile := ctx.Args().Get(1)
	caBytes, err := readCertificateInputWithSLHLimit(caFile, maxBytes, slhMax)
	if err != nil {
		return errs.FileError(err, caFile)
	}
	caBlock, _ := pem.Decode(caBytes)
	if caBlock == nil {
		return errors.Errorf("could not parse certificate file '%s'", caFile)
	}

	chainFile := ctx.Args().Get(2)
	if classifyCertificateBlock(crtBlock) == "composite" || classifyCertificateBlock(caBlock) == "composite" {
		if certificateHasSLH(crtBlock.Bytes) || certificateHasSLH(caBlock.Bytes) {
			maxBytes = min(maxBytes, slhMax)
		}
		if int64(len(crtBytes)) > maxBytes || int64(len(caBytes)) > maxBytes ||
			!singleCompositeObject(crtBytes, "CERTIFICATE", crtBlock.Bytes) || !singleCompositeObject(caBytes, "CERTIFICATE", caBlock.Bytes) ||
			compositeCSRPathAliasesKey(crtFile, chainFile) || compositeCSRPathAliasesKey(caFile, chainFile) {
			return errors.New("a composite bundle requires two single certificates and a distinct output")
		}
		if err := composite.CheckTransportChain([][]byte{crtBlock.Bytes, caBlock.Bytes}); err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(crtBlock.Bytes)
		if err != nil {
			return err
		}
		if kemSubject(cert.RawSubjectPublicKeyInfo) {
			parent, err := x509.ParseCertificate(caBlock.Bytes)
			if err != nil || composite.CheckKEMIssuer(cert, parent) != nil {
				return errors.New("KEM bundle issuer does not match the certificate")
			}
		} else {
			limits := utils.CompositeDERLimits(maxBytes)
			if composite.CheckMixedIssuer(crtBlock.Bytes, caBlock.Bytes, limits) != nil {
				return errors.New("composite bundle issuer does not match the certificate")
			}
			parent, err := composite.ParseMixedCertificate(caBlock.Bytes, limits)
			profile := profileLeaf
			if cert.IsCA {
				profile = profileIntermediateCA
			}
			if err != nil || validateIssuer(parent, profile, cert.MaxPathLen) != nil {
				return errors.New("composite bundle requires a CA certificate")
			}
		}
	}
	if err := fileutil.WriteFile(chainFile,
		append(pem.EncodeToMemory(crtBlock), pem.EncodeToMemory(caBlock)...), 0o600); err != nil {
		return err
	}

	ui.Printf("Your certificate has been saved in %s.\n", chainFile)
	return nil
}
