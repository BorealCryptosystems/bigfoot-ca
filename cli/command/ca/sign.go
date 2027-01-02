package ca

import (
	"crypto/x509"
	"strings"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func signCertificateCommand() cli.Command {
	return cli.Command{
		Name:   "sign",
		Action: command.ActionFunc(signCertificateAction),
		Usage:  "generate a new certificate from signing a certificate request",
		UsageText: `**bigfoot ca sign** <csr-file> <crt-file>
[**--token**=<token>] [**--issuer**=<name>] [**--provisioner-password-file=<file>]
[**--issuer-generation**=<uuid>] [**--population**=<name>]
[**--not-before**=<time|duration>] [**--not-after**=<time|duration>]
[**--set**=<key=value>] [**--set-file**=<file>]
[**--acme**=<uri>] [**--standalone**] [**--webroot**=<file>]
[**--acme-account-file**=<file>] [**--acme-account-password-file**=<file>]
[**--order-file**=<file>]
[**--contact**=<email>] [**--http-listen**=<address>]
[**--acme-challenge**=<type>] [**--tls-alpn-listen**=<address>] [**--console**]
[**--x5c-cert**=<file>] [**--x5c-key**=<file>] [**--k8ssa-token-path**=<file>]
[**--offline**] [**--password-file**=<file>] [**--ca-url**=<uri>]
[**--root**=<file>] [**--context**=<name>]`,
		Description: `**bigfoot ca sign** command signs the given csr and generates a new certificate.

Composite and SLH ACME requests require --acme-account-file. For a native
CSR, use --acme-account-file with --acme and --ca-root to verify a mixed
issuer chain. For direct signing, --ca-root pins the certificate signing
anchor separately from --root, which verifies the HTTPS service. A new encrypted
account is saved before ordering. Use a separate --acme-account-password-file
or enter the password when prompted. The private order URL is recorded
in --order-file (default <crt-file>.order). Keep these files after an
interruption and investigate the original order before requesting another.

## POSITIONAL ARGUMENTS

<csr-file>
:  File with the certificate signing request (PEM format)

<crt-file>
:  File to write the certificate (PEM format)

## EXAMPLES

Sign a new certificate for the given CSR:
'''
$ TOKEN=$(bigfoot ca token internal.example.com)
$ bigfoot ca sign --token $TOKEN internal.csr internal.crt
'''

Sign a new certificate with a 1h validity:
'''
$ TOKEN=$(bigfoot ca token internal.example.com)
$ bigfoot ca sign --token $TOKEN --not-after=1h internal.csr internal.crt
'''

Sign a new certificate using the offline mode, requires the configuration
files, certificates, and keys created with **bigfoot ca init**:
'''
$ bigfoot ca sign --offline internal internal.csr internal.crt
'''

Sign a new certificate using the offline mode with additional flag to avoid
console prompts:
'''
$ bigfoot ca sign --offline --password-file ./pass.txt internal internal.csr internal.crt
'''

Sign a new certificate using an X5C provisioner:
NOTE: You must have a X5C provisioner configured (using **bigfoot ca provisioner add**).
'''
$ bigfoot ca sign foo.internal foo.csr foo.crt --x5c-cert leaf-x5c.crt --x5c-key leaf-x5c.key
'''

When the X5C authentication certificate uses SLH-DSA, the online request
uses the versioned proof body. Supply the stable **--authority-id** and
**--provisioner-id** values, **--root** for service TLS and **--ca-root** for
the issued X.509 chain. The proof signs the request fields and CSR binding.
After a successful presentation has indexed the X5C certificate, use
**--slh-proof-reference-only** to send its thumbprint without its chain.

**Certificate Templates** - With a provisioner configured with a custom
template we can use the **--set** flag to pass user variables:
'''
$ bigfoot ca sign foo.csr foo.crt --set dnsNames=foo.internal.com
$ bigfoot ca sign foo.csr foo.crt --set dnsNames='["foo.internal.com","bar.internal.com"]'
'''

Or you can pass them from a file using **--set-file**:
'''
$ cat path/to/data.json
{
	"dnsNames": ["foo.internal.com","bar.internal.com"]
}
$ bigfoot ca sign foo.csr foo.crt --set-file path/to/data.json
'''

**bigfoot CA ACME** - In order to use the Bigfoot CA ACME protocol you must add a
ACME provisioner to the Bigfoot CA config. See **bigfoot ca provisioner add -h**.

Sign a CSR using the Bigfoot CA ACME server and a standalone server
to serve the challenges locally (standalone mode is the default):
'''
$ bigfoot ca sign foo.csr foo.crt --provisioner my-acme-provisioner
'''

Sign a CSR using the Bigfoot CA ACME server and an existing server
along with webroot mode to serve the challenges locally:
'''
$ bigfoot ca sign foo.csr foo.crt \
  --provisioner my-acme-provisioner --webroot "./acme-www" \
'''

Sign a CSR using the ACME protocol served by another online CA (not Bigfoot CA,
e.g. letsencrypt). NOTE: Let's Encrypt requires that the Subject Common Name
of a requested certificate be validated as an Identifier in the ACME order along
with any other SANS. Therefore, the Common Name must be a valid DNS Name. The
Bigfoot CA does not impose this requirement.
'''
$ bigfoot ca sign foo.csr foo.crt \
--acme https://acme-staging-v02.api.letsencrypt.org/directory
'''`,
		Flags: []cli.Flag{
			utils.ExpectedEKUFlag(),
			flags.Token,
			flags.Provisioner,
			flags.ProvisionerPasswordFile,
			flags.NotBefore,
			flags.NotAfter,
			flags.TemplateSet,
			flags.TemplateSetFile,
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
			acmeStandaloneFlag,
			acmeWebrootFlag,
			acmeContactFlag,
			acmeAccountAlgorithmFlag,
			acmeAccountFileFlag,
			acmeAccountPasswordFileFlag,
			cli.StringFlag{Name: "order-file", Usage: "Private composite ACME order URL file (default <crt-file>.order)."},
			acmeHTTPListenFlag,
			acmeChallengeFlag,
			acmeTLSALPNListenFlag,
			flags.K8sSATokenPathFlag,
			flags.CaConfig,
			flags.CaURL,
			flags.IssuerGeneration,
			flags.CertificatePopulation,
			flags.Root,
			cli.StringFlag{Name: "ca-root", Usage: "Trusted signing root PEM for validating the issued certificate chain."},
			cli.StringFlag{Name: "authority-id", Usage: "Stable logical CA ID for an online SLH proof."},
			cli.StringFlag{Name: "provisioner-id", Usage: "Stable X5C provisioner ID for an online SLH proof."},
			cli.BoolFlag{Name: "slh-proof-reference-only", Usage: "Refer to an SLH X5C certificate already indexed by the CA instead of presenting its chain."},
			cli.Int64Flag{Name: "slh-proof-max-jws-bytes", Usage: "Maximum encoded SLH proof JWS size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-csr-bytes", Usage: "Maximum DER size of an SLH proof CSR in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-certificate-bytes", Usage: "Maximum DER size of one presented SLH proof certificate in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-chain-bytes", Usage: "Maximum total DER size of the presented SLH proof chain in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-application-bytes", Usage: "Maximum decoded SLH proof application content size in bytes."},
			cli.IntFlag{Name: "slh-proof-max-certificates", Usage: "Maximum number of presented SLH proof certificates."},
			cli.Int64Flag{Name: "slh-proof-max-body-bytes", Usage: "Maximum encoded SLH proof request size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-response-bytes", Usage: "Maximum encoded SLH signing response size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-header-bytes", Usage: "Maximum protected SLH proof JWS header size in bytes."},
			cli.DurationFlag{Name: "slh-proof-lifetime", Usage: "Lifetime of an online SLH proof, for example 120s."},
			cli.DurationFlag{Name: "slh-proof-request-timeout", Usage: "Timeout for the online SLH proof HTTP request; defaults to the CA client timeout."},
			flags.Context,
		},
	}
}

func signCertificateAction(ctx *cli.Context) error {
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return err
	}
	if (selected != nil || group != nil) && (ctx.Bool("offline") || ctx.IsSet("acme") || hasSignedACMEFiles(ctx) || ctx.String("x5c-cert") != "") {
		return errors.New("--issuer-generation or --population requires online native signing with a JWK token")
	}
	if _, err := utils.ExpectedEKUs(ctx); err != nil {
		return err
	}
	if err := errs.NumberOfArguments(ctx, 2); err != nil {
		return err
	}

	args := ctx.Args()
	csrFile := args.Get(0)
	crtFile := args.Get(1)
	if hasSignedACMEFiles(ctx) && (ctx.String("x5c-cert") != "" || ctx.String("token") != "" || ctx.Bool("offline")) {
		return errors.New("ACME account and order files require ACME issuance")
	}
	if ctx.String("x5c-cert") != "" {
		maxBytes, limitErr := utils.SLHMaxBytes(ctx)
		if limitErr != nil {
			return limitErr
		}
		chain, signer, selected, proofErr := slhProofV1SignAuth(ctx, maxBytes)
		if proofErr != nil {
			return proofErr
		}
		if selected {
			return slhSignV1(ctx, csrFile, crtFile, chain,
				signer, maxBytes)
		}
	}
	tok := ctx.String("token")
	offline := ctx.Bool("offline")

	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	data, err := utils.ReadFileWithCompositeLimit(csrFile, maxBytes, compositeCSRPrefix)
	if err != nil {
		return err
	}
	if selected, err := signSLHSubject(ctx, data, maxBytes); selected || err != nil {
		return err
	}
	csrInt, err := pemutil.Parse(data, pemutil.WithFilename(csrFile))
	if err != nil {
		return err
	}
	csr, ok := csrInt.(*x509.CertificateRequest)
	if !ok {
		return errors.Errorf("error parsing %s: file is not a certificate request", csrFile)
	}
	verified, err := verifySigningCSR(csr, data, maxBytes)
	if err != nil {
		return err
	}
	if err := utils.CheckCSRUsages(ctx, csr); err != nil {
		return err
	}
	if ctx.IsSet("san") && (verified != nil || hasSignedACMEFiles(ctx) || ctx.IsSet("acme") || ctx.String("ca-root") != "") {
		return errors.New("--san cannot change a signed CSR")
	}
	if verified == nil && (hasSignedACMEFiles(ctx) || ctx.IsSet("acme") && ctx.String("ca-root") != "") {
		return issueProtectedNativeACME(ctx, csr)
	}
	if verified != nil {
		if sameCompositePath(csrFile, crtFile) || ctx.String("kms") != "" || ctx.IsSet("acme") && tok != "" {
			return errors.New("composite signing requires distinct paths and one authorization method")
		}
		if !offline {
			if err := selectCompositeServiceRoot(ctx); err != nil {
				return err
			}
		}
	}

	// offline and token are incompatible because the token is generated before
	// the start of the offline CA.
	if offline && tok != "" {
		return errs.IncompatibleFlagWithFlag(ctx, "offline", "token")
	}

	// certificate flow unifies online and offline flows on a single api
	flow, err := cautils.NewCertificateFlow(ctx, cautils.WithCertificateRequest(csr))
	if err != nil {
		return err
	}

	if tok == "" {
		// Use the ACME protocol with a different certificate authority.
		if ctx.IsSet("acme") {
			if verified != nil {
				return submitACMECompositeCSR(ctx, "", verified, crtFile)
			}
			return cautils.ACMESignCSRFlow(ctx, csr, crtFile, "")
		}
		sans := ctx.StringSlice("san")
		sans = mergeSans(sans, csr)
		if tok, err = flow.GenerateToken(ctx, csr.Subject.CommonName, sans); err != nil {
			var acmeTokenErr *cautils.ACMETokenError
			if errors.As(err, &acmeTokenErr) {
				if verified != nil {
					return submitACMECompositeCSR(ctx, acmeTokenErr.Name, verified, crtFile)
				}
				return cautils.ACMESignCSRFlow(ctx, csr, crtFile, acmeTokenErr.Name)
			}
			return err
		}
	}
	if hasSignedACMEFiles(ctx) {
		return errors.New("ACME account and order files require ACME issuance")
	}
	if ctx.IsSet("acme-account-algorithm") {
		return errors.New("--acme-account-algorithm requires ACME")
	}

	// Validate common name
	jwt, err := token.ParseInsecure(tok)
	if err != nil {
		return errors.Wrap(err, "error parsing flag '--token'")
	}
	switch jwt.Payload.Type() {
	case token.OIDC, token.AWS, token.GCP, token.Azure, token.K8sSA:
		// Common name will be validated on the server side, it depends on
		// server configuration.
	default:
		if !strings.EqualFold(jwt.Payload.Subject, csr.Subject.CommonName) {
			return errors.Errorf("token subject '%s' and CSR CommonName '%s' do not match", jwt.Payload.Subject, csr.Subject.CommonName)
		}
	}

	if verified != nil {
		return submitCompositeCSR(ctx, flow, tok, verified, crtFile)
	}

	// Sign
	response, err := signNativeWithAnchor(ctx, flow, tok, api.NewCertificateRequest(csr), crtFile)
	if err := cautils.ReportIssuanceResult(ctx.App.Writer, response, err); err != nil {
		return err
	}

	ui.PrintSelected("Certificate", crtFile)
	return nil
}

func mergeSans(sans []string, csr *x509.CertificateRequest) []string {
	uniq := make([]string, 0)
	m := make(map[string]bool)
	for _, s := range sans {
		if _, ok := m[s]; !ok {
			uniq = append(uniq, s)
			m[s] = true
		}
	}
	for _, s := range csr.DNSNames {
		if _, ok := m[s]; !ok {
			uniq = append(uniq, s)
			m[s] = true
		}
	}
	for _, ip := range csr.IPAddresses {
		s := ip.String()
		if _, ok := m[s]; !ok {
			uniq = append(uniq, s)
			m[s] = true
		}
	}
	for _, s := range csr.EmailAddresses {
		if _, ok := m[s]; !ok {
			uniq = append(uniq, s)
			m[s] = true
		}
	}
	for _, u := range csr.URIs {
		s := u.String()
		if _, ok := m[s]; !ok {
			uniq = append(uniq, s)
			m[s] = true
		}
	}
	return uniq
}
