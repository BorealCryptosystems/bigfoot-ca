package ca

import (
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"time"

	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func certificateCommand() cli.Command {
	return cli.Command{
		Name:   "certificate",
		Action: command.ActionFunc(certificateAction),
		Usage:  "generate a new private key and certificate signed by the root certificate",
		UsageText: `**bigfoot ca certificate** <subject> <crt-file> <key-file>
[**--token**=<token>]  [**--issuer**=<name>] [**--provisioner-password-file**=<file>]
[**--not-before**=<time|duration>] [**--not-after**=<time|duration>]
[**--san**=<SAN>] [**--set**=<key=value>] [**--set-file**=<file>]
[**--acme**=<file>] [**--standalone**] [**--webroot**=<file>]
[**--acme-account-file**=<file>] [**--acme-account-password-file**=<file>]
[**--order-file**=<file>]
[**--contact**=<email>] [**--http-listen**=<address>]
[**--acme-challenge**=<type>] [**--tls-alpn-listen**=<address>]
[**--kty**=<type>] [**--curve**=<curve>] [**--size**=<size>] [**--console**]
[**--x5c-cert**=<file>] [**--x5c-key**=<file>] [**--k8ssa-token-path**=<file>]
[**--offline**] [**--password-file**] [**--ca-url**=<uri>] [**--root**=<file>]
[**--issuer-generation**=<uuid>] [**--population**=<name>]
[**--context**=<name>]`,
		Description: `**bigfoot ca certificate** command generates a new certificate pair

Use --ca-root for the signing CA and --root for HTTPS when requesting
a mixed chain. Set --password-file for a new protected subject key.
For online native issuance without --ca-root, pass an explicit --token
or a separate --provisioner-password-file to distinguish the subject
password from the provisioner password.
For an online JWK provisioner, the command creates the CSR before signing its
authorization token. --issuer-generation selects an authorized generation;
omitting it leaves the choice to the authority's default. The token binds the
exact CSR and any explicit generation. Other provisioners cannot select a
generation through this option.
Composite, SLH and pinned ACME requests require --acme-account-file. A new encrypted
account is saved before ordering. Use a separate --acme-account-password-file
or enter the password when prompted. The private order URL is recorded
in --order-file (default <crt-file>.order). Keep these files after an
interruption and investigate the original order before requesting another.

## POSITIONAL ARGUMENTS

<subject>
:  The Common Name, DNS Name, or IP address that will be set as the
Subject Common Name for the certificate. If no Subject Alternative Names (SANs)
are configured (via the --san flag) then the <subject> will be set as the only SAN.

<crt-file>
:  File to write the certificate (PEM format)

<key-file>
:  File to write the private key (PEM format)

## EXAMPLES

Request a new certificate for a given domain. There are no additional SANs
configured, therefore (by default) the <subject> will be used as the only
SAN extension: DNS Name internal.example.com:
'''
$ TOKEN=$(bigfoot ca token internal.example.com)
$ bigfoot ca certificate --token $TOKEN internal.example.com internal.crt internal.key
'''

Request a new certificate with multiple Subject Alternative Names. The Subject
Common Name of the certificate will be 'foobar'. However, because additional SANs are
configured using the --san flag and 'foobar' is not one of these, 'foobar' will
not be in the SAN extensions of the certificate. The certificate will have 2
IP Address extensions (1.1.1.1, 10.2.3.4) and 1 DNS Name extension (hello.example.com):
'''
$ bigfoot ca certificate --san 1.1.1.1 --san hello.example.com --san 10.2.3.4 foobar internal.crt internal.key
'''

Request a new certificate with a 1h validity:
'''
$ TOKEN=$(bigfoot ca token internal.example.com)
$ bigfoot ca certificate --token $TOKEN --not-after=1h internal.example.com internal.crt internal.key
'''

Request a new certificate using the offline mode, requires the configuration
files, certificates, and keys created with **bigfoot ca init**:
'''
$ bigfoot ca certificate --offline internal.example.com internal.crt internal.key
'''

Request a new certificate using the offline mode with additional flags to avoid
console prompts:
'''
$ bigfoot ca certificate --offline \
	--password-file ./pass.txt \
	--provisioner foo \
	--provisioner-password-file ./provisioner-pass.txt \
	internal.example.com internal.crt internal.key
'''

Request a new certificate using an OIDC provisioner:
'''
$ bigfoot ca certificate --token $(bigfoot oauth --oidc --bare) joe@example.com joe.crt joe.key
'''

Request a new certificate using an OIDC provisioner while remaining in the console:
'''
$ bigfoot ca certificate joe@example.com joe.crt joe.key --issuer Google --console
'''

Request a new certificate with an RSA public key (default is ECDSA256):
'''
$ bigfoot ca certificate foo.internal foo.crt foo.key --kty RSA --size 4096
'''

Request a new certificate with an X5C provisioner:
'''
$ bigfoot ca certificate foo.internal foo.crt foo.key --x5c-cert x5c.cert --x5c-key x5c.key
'''

Request a new certificate with an X5C provisioner using a certificate and private key stored on a YubiKey:
'''
$ bigfoot ca certificate joe@example.com joe.crt joe.key \
  --x5c-cert yubikey:slot-id=9a \
  --x5c-key 'yubikey:slot-id=9a?pin=value=123456'
'''

**Certificate Templates** - With a provisioner configured with a custom
template we can use the **--set** flag to pass user variables:
'''
$ bigfoot ca certificate foo.internal foo.crt foo.key --set emailAddresses=root@internal.com
$ bigfoot ca certificate foo.internal foo.crt foo.key --set emailAddresses='["foo@internal.com","root@internal.com"]'
'''

Or you can pass them from a file using **--set-file**:
'''
$ cat path/to/data.json
{
	"emailAddresses": ["foo@internal.com","root@internal.com"]
}
$ bigfoot ca certificate foo.internal foo.crt foo.key --set-file path/to/data.json
'''

**Bigfoot CA ACME** - In order to use the Bigfoot CA ACME protocol you must add a
ACME provisioner to the Bigfoot CA config. See **bigfoot ca provisioner add -h**.

Request a new certificate using the Bigfoot CA ACME server and a standalone server
to serve the challenges locally (standalone mode is the default):
'''
$ bigfoot ca certificate foobar foo.crt foo.key --provisioner my-acme-provisioner --san foo.internal --san bar.internal
'''

Request a new certificate using the Bigfoot CA ACME server and an existing server
along with webroot mode to serve the challenges locally:
'''
$ bigfoot ca certificate foobar foo.crt foo.key --provisioner my-acme-provisioner --webroot "./acme-www" \
--san foo.internal --san bar.internal
'''

Request a new certificate using the ACME protocol not served via the Bigfoot CA
(e.g. letsencrypt). NOTE: Let's Encrypt requires that the Subject Common Name
of a requested certificate be validated as an Identifier in the ACME order along
with any other SANS. Therefore, the Common Name must be a valid DNS Name. The
Bigfoot CA does not impose this requirement.
'''
$ bigfoot ca certificate foo.internal foo.crt foo.key \
--acme https://acme-staging-v02.api.letsencrypt.org/directory --san bar.internal
'''`,
		Flags: []cli.Flag{
			utils.ExpectedEKUFlag(),
			cli.StringSliceFlag{
				Name: "san",
				Usage: `Add <dns|ip|email|uri> Subject Alternative Name(s) (SANs)
that should be authorized. Use the '--san' flag multiple times to configure
multiple SANs. The '--san' flag and the '--token' flag are mutually exclusive.`,
			},
			cli.StringFlag{
				Name:  "attestation-ca-url",
				Usage: "The base url of the Attestation CA to use",
			},
			cli.StringFlag{
				Name:  "attestation-ca-root",
				Usage: "The path to the PEM <file> with trusted roots when connecting to the Attestation CA",
			},
			cli.BoolFlag{
				Name:   "attestation-ca-insecure",
				Usage:  "Disables TLS server validation when connecting to the Attestation CA",
				Hidden: true,
			},
			cli.StringFlag{
				Name:  "tpm-storage-directory",
				Usage: "The directory where TPM keys and certificates will be stored",
				Value: filepath.Join(step.Path(), "tpm"),
			},
			flags.TemplateSet,
			flags.TemplateSetFile,
			flags.CaConfig,
			flags.CaURL,
			flags.IssuerGeneration,
			flags.CertificatePopulation,
			flags.Root,
			cli.StringFlag{
				Name:  "ca-root",
				Usage: "Trusted signing CA root PEM for native, KEM, composite and SLH-DSA certificates.",
			},
			flags.Token,
			flags.Context,
			flags.Provisioner,
			flags.ProvisionerPasswordFile,
			flags.KTY,
			flags.Curve,
			flags.Size,
			flags.NotAfter,
			flags.NotBefore,
			flags.AttestationURI,
			flags.Force,
			flags.Offline,
			flags.PasswordFile,
			flags.Console,
			flags.KMSUri,
			flags.X5cCert,
			flags.X5cKey,
			flags.X5cChain,
			flags.NebulaCert,
			flags.NebulaKey,
			acmeFlag,
			cli.BoolFlag{Name: "retrieve-order", Usage: "Recover a signed or KEM order from its protected order file without issuing."},
			cli.StringFlag{Name: "kem-enrollment", Usage: "KEM enrollment method. Only acme-pop-01 is available."},
			cli.StringFlag{Name: "order-file", Usage: "Private ACME order URL file for composite, SLH and KEM issuance (default <crt-file>.order), or read-only retrieval."},
			cli.StringFlag{Name: "previous-certificate", Usage: "Previous certificate with its chain for recovery of a replacement order."},
			cli.BoolFlag{Name: "order-json", Usage: "Report order retrieval status as JSON."},
			acmeStandaloneFlag,
			acmeWebrootFlag,
			acmeContactFlag,
			acmeAccountAlgorithmFlag,
			acmeAccountFileFlag,
			acmeAccountPasswordFileFlag,
			acmeHTTPListenFlag,
			acmeChallengeFlag,
			acmeTLSALPNListenFlag,
			flags.K8sSATokenPathFlag,
		},
	}
}

func certificateAction(ctx *cli.Context) (result error) {
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return err
	}
	if selected != nil || group != nil {
		_, kem := certificateKEMProfile(ctx.String("kty"))
		if ctx.Bool("offline") || ctx.IsSet("acme") || hasSignedACMEFiles(ctx) || ctx.String("x5c-cert") != "" ||
			ctx.Bool("retrieve-order") || kem {
			return errors.New("--issuer-generation or --population requires online native signing with a JWK token")
		}
	}
	if _, err := utils.ExpectedEKUs(ctx); err != nil {
		return err
	}
	if err := errs.MinMaxNumberOfArguments(ctx, 2, 3); err != nil {
		return err
	}

	// Allow two arguments with the attestation uri.
	if ctx.NArg() == 2 && ctx.String("attestation-uri") == "" {
		return errs.TooFewArguments(ctx)
	}

	args := ctx.Args()
	subject := args.Get(0)
	crtFile, keyFile := args.Get(1), args.Get(2)
	if _, kem := certificateKEMProfile(ctx.String("kty")); kem && ctx.IsSet("expected-eku") {
		return errors.New("--expected-eku applies to signing certificates only")
	}
	if ctx.IsSet("kem-enrollment") {
		if _, ok := certificateKEMProfile(ctx.String("kty")); !ok || ctx.Bool("retrieve-order") || ctx.String("kem-enrollment") != "acme-pop-01" {
			return errors.New("only acme-pop-01 is available for a new KEM order")
		}
	}
	if ctx.Bool("retrieve-order") {
		return retrieveOrderAction(ctx)
	}
	if ctx.IsSet("previous-certificate") || ctx.Bool("order-json") {
		return errors.New("order recovery options require --retrieve-order")
	}
	if profile, ok := certificateKEMProfile(ctx.String("kty")); ok {
		return cautils.ACMEKEMCreateCertFlow(ctx, profile,
			ctx.String("provisioner"))
	}
	if (hasSignedACMEFiles(ctx) || ctx.IsSet("acme") && ctx.String("ca-root") != "") && !capability.IsComposite(ctx.String("kty")) && !capability.IsSLH(ctx.String("kty")) {
		return issueProtectedNativeACME(ctx, nil)
	}
	if capability.IsComposite(ctx.String("kty")) && !ctx.Bool("offline") {
		if err := selectCompositeServiceRoot(ctx); err != nil {
			return err
		}
	}
	if capability.IsComposite(ctx.String("kty")) && ctx.IsSet("acme") {
		return issueACMECompositeCertificate(ctx, "")
	}
	if capability.IsSLH(ctx.String("kty")) && ctx.IsSet("acme") {
		return issueACMESLHCertificate(ctx, "")
	}
	if capability.IsSLH(ctx.String("kty")) && !ctx.Bool("offline") {
		if err := selectSLHServiceRoot(ctx); err != nil {
			return err
		}
	}

	tok := ctx.String("token")
	offline := ctx.Bool("offline")
	sans := ctx.StringSlice("san")

	switch {
	case offline && tok != "":
		// offline and token are incompatible because the token is generated before
		// the start of the offline CA.
		return errs.IncompatibleFlagWithFlag(ctx, "offline", "token")
	case ctx.String("attestation-uri") != "" && ctx.String("kms") != "":
		// attestation-uri and kms are incompatible because the ACME-DA flow
		// expects all necessary parameters in the attestation-uri, and having
		// both can be confusing.
		return errs.IncompatibleFlagWithFlag(ctx, "attestation-uri", "kms")
	}

	// certificate flow unifies online and offline flows on a single api
	flow, err := cautils.NewCertificateFlow(ctx)
	if err != nil {
		return err
	}

	// Use the ACME protocol with a different certificate authority.
	if tok == "" && ctx.IsSet("acme") {
		return cautils.ACMECreateCertFlow(ctx, "")
	}
	authorization, err := flow.PrepareCertificateAuthorization(ctx, tok, subject, sans)
	if err != nil {
		var acmeTokenErr *cautils.ACMETokenError
		if errors.As(err, &acmeTokenErr) {
			if capability.IsComposite(ctx.String("kty")) {
				return issueACMECompositeCertificate(ctx, acmeTokenErr.Name)
			}
			if capability.IsSLH(ctx.String("kty")) {
				return issueACMESLHCertificate(ctx, acmeTokenErr.Name)
			}
			return cautils.ACMECreateCertFlow(ctx, acmeTokenErr.Name)
		}
		return err
	}
	if hasSignedACMEFiles(ctx) {
		return errors.New("ACME account and order files require ACME issuance")
	}
	if ctx.IsSet("acme-account-algorithm") {
		return errors.New("--acme-account-algorithm requires ACME")
	}
	if capability.IsComposite(ctx.String("kty")) {
		return issueCompositeCertificate(ctx, flow, authorization, crtFile, keyFile)
	}
	if capability.IsSLH(ctx.String("kty")) {
		return issueSLHCertificate(ctx, authorization, crtFile, keyFile)
	}

	req, pk, err := flow.CreateAuthorizedSignRequest(ctx, authorization)
	if err != nil {
		return err
	}

	tok = req.OTT
	jwt, err := token.ParseInsecure(tok)
	if err != nil {
		return err
	}

	switch jwt.Payload.Type() {
	case token.JWK: // Validate that subject matches the CSR common name.
		if ctx.String("token") != "" && len(sans) > 0 {
			return errs.MutuallyExclusiveFlags(ctx, "token", "san")
		}
		if !strings.EqualFold(subject, req.CsrPEM.Subject.CommonName) {
			return errors.Errorf("token subject '%s' and argument '%s' do not match", req.CsrPEM.Subject.CommonName, subject)
		}
	case token.OIDC, token.AWS, token.GCP, token.Azure, token.K8sSA:
		// Common name will be validated on the server side, it depends on
		// server configuration.
	default:
		return errors.New("token is not supported")
	}

	// A historical provisioner-only --password-file must not silently
	// become the subject password. The two roles are unambiguous with a
	// supplied OTT or a separate provisioner password.
	pinned := ctx.String("ca-root") != ""
	protect := ctx.IsSet("password-file") && (ctx.String("token") != "" || ctx.String("provisioner-password-file") != "")
	if (pinned || protect) && !offline {
		if slhLifecyclePathsAlias(crtFile, keyFile) || slhLifecyclePathsAlias(ctx.String("password-file"), keyFile) {
			return errors.New("signature subject key and certificate paths must differ")
		}
		if err := newSignatureOutput(crtFile); err != nil {
			return err
		}
		if pinned {
			maxBytes, err := utils.SLHMaxBytes(ctx)
			if err != nil {
				return err
			}
			if _, err := signingAnchor(ctx, maxBytes, utils.SLHDERLimits(maxBytes), time.Now()); err != nil {
				return err
			}
		}
		if err := protectNativeSubjectKey(ctx, keyFile, pk); err != nil {
			return err
		}
		response, err := signNativeWithAnchor(ctx, flow, tok, req.CsrPEM, crtFile)
		defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
		if err != nil {
			return err
		}
		ui.PrintSelected("Certificate", crtFile)
		return nil
	}
	response, err := signNativeWithAnchor(ctx, flow, tok, req.CsrPEM, crtFile)
	defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
	if err != nil {
		return err
	}

	_, err = pemutil.Serialize(pk, pemutil.ToFile(keyFile, 0600))
	if err != nil {
		return err
	}

	ui.PrintSelected("Certificate", crtFile)
	ui.PrintSelected("Private Key", keyFile)
	return nil
}
