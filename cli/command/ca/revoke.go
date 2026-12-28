package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/urfave/cli"
	"golang.org/x/crypto/ocsp"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func revokeCertificateCommand() cli.Command {
	return cli.Command{
		Name:   "revoke",
		Action: command.ActionFunc(revokeCertificateAction),
		Usage:  "revoke a certificate",
		UsageText: `**bigfoot ca revoke** [<serial-number>]
[**--cert**=<file>] [**--key**=<file>] [**--token**=<ott>]
[**--reason**=<string>] [**--reasonCode**=<code>] [**--offline**]
[**--issuance-id**=<uuid>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]
[**--acme**=<url> **--acme-account-file**=<file> **--ca-root**=<file>
 [**--acme-account-password-file**=<file>]]
[**--check-crl** **--ca-root**=<file> [**--target-chain**=<file>]]`,
		Description: `
**bigfoot ca revoke** command revokes a certificate with the given serial
number.

Recording revocation prevents renewal. The CA may also publish the serial
on a certificate revocation list (CRL). Relying parties must check current
revocation information to detect revocation before the certificate expires.

A successful response confirms recording. CRL publication remains unknown
unless a current, authenticated CRL confirms the serial. Use
**--check-crl** with **--ca-url**, **--root**, **--ca-root** and the target
leaf and issuer bundle in **--cert** or, for a serial authorized by a token,
**--target-chain**. A missing serial only describes the authenticated list
observed at that moment. A failed publication
check does not undo a recorded revocation. Do not repeat a request after an
uncertain response without reconciling the result.

With **--json**, stdout contains one recording result only after confirmation.
The server publication announcement and the independent CRL check are separate.
A failed requested CRL check returns a nonzero exit status while retaining that
recording result. Diagnostics go to stderr; do not repeat the revocation.

The CA authorizes the requested serial using the selected credential.

For local CA-key compromise, use **--offline --local-ca-key <ca.pem>** with
**--registry-dir**, **--registry-config**, **--operation-id**, **--actor-digest**,
**--proof-digest** and **--reasonCode CACompromise**. Stop every writer and use
operator-controlled paths. This blocks the exact registered CA key locally;
it neither revokes the CA certificate at its parent nor creates a CRL entry.
No signer, private key or network call is needed. The default blocks the whole
key; **--compromised-component** restricts the compromised material selector.
Read a lost response with **ca keys ca-revocation <operation-id>**; do not retry.

For a native scoped authority, **--issuance-id** binds the request to one exact
issuance as well as its serial. It is accepted once and must be a canonical UUID.
A generated or supplied provisioner token must name that UUID as its subject.
With mTLS, the selected issuance must also match the holder certificate.
The response preserves the issuance ID and the server's publication observation;
this observation does not replace independent verification of the current CRL.
The selector is also carried in a native holder SLH proof envelope. Offline
and ACME revocation do not carry it.

For an online SLH-DSA certificate, **--cert** and **--key** use a versioned
X.509 proof in the request body instead of mTLS. Set **--authority-id** and
**--provisioner-id** to the stable IDs of the CA and the original issuance
provisioner for a scoped authority, or the authorizing X5C provisioner otherwise. **--root** trusts the service TLS endpoint; **--ca-root**
identifies the X.509 trust anchor. The serial argument is optional and,
when supplied, is bound to the signed proof. The X5C provisioner still
decides whether this identity may revoke the selected certificate.
For a scoped authority the issuance receipt resolves the holder certificate.
For a legacy X5C authority it must first be indexed. **--slh-proof-reference-only** sends
its thumbprint without its chain; an unknown thumbprint is refused.

For ACME account revocation of any supported leaf, supply **--cert**, **--ca-root**, **--acme** and the encrypted
**--acme-account-file**. The account signs the ACME revocation request;
a KEM subject key cannot sign a JWS. The optional serial argument
must match **--cert**. **--key**, **--token** and offline mode are refused.
An expired KEM leaf may be targeted if the complete path was valid at its
expiry and all its issuers are still valid. ACME account flags are rejected
for other certificate types.

When you supply a serial number, you're prompted to choose a provisioner,
and a provisioner token is transparently generated. The CA checks access.

For an online certificate that supports mTLS, supply **--cert** and
**--key** without a serial number to authenticate as the certificate holder.

Certificates generated using an OIDC provisioner cannot be revoked
by their serial number.

## POSITIONAL ARGUMENTS

<serial-number>
:  The serial number of the certificate that should be revoked. Can be left blank,
either to be supplied by prompt, or when using the --cert and --key flags for
revocation over mTLS.

## EXAMPLES

Revoke a certificate using a transparently generated JWK provisioner token and the default
'unspecified' reason:
'''
$ bigfoot ca revoke 308893286343609293989051180431574390766
'''

Revoke a certificate using a transparently generated token and configured reason
and reasonCode:
'''
$ bigfoot ca revoke --reason "laptop compromised" --reasonCode 1 308893286343609293989051180431574390766
'''

Revoke a certificate using a transparently generated token and configured reason
and stringified reasonCode:
'''
$ bigfoot ca revoke --reason "laptop compromised" --reasonCode "key compromise" 308893286343609293989051180431574390766
'''

Revoke a certificate using that same certificate to validate and authorize the
request (rather than a token) over mTLS:
'''
$ bigfoot ca revoke --cert mike.cert --key mike.key
'''

Revoke a certificate using a JWK token, pre-generated by a provisioner, to authorize
the request with the CA:
'''
$ TOKEN=$(bigfoot ca token --revoke 308893286343609293989051180431574390766)
$ bigfoot ca revoke --token $TOKEN 308893286343609293989051180431574390766
'''

Revoke a certificate in offline mode:
'''
$ bigfoot ca revoke --offline 308893286343609293989051180431574390766
'''

Revoke a certificate in offline mode using --cert and --key (the cert/key pair
will be validated against the root and intermediate certificates configured in
the Bigfoot CA):
'''
$ bigfoot ca revoke --offline --cert foo.crt --key foo.key
'''`,
		Flags: []cli.Flag{
			cli.StringFlag{
				Name:  "cert",
				Usage: `The <file> containing the cert that should be revoked.`,
			},
			cli.StringFlag{
				Name:  "key",
				Usage: `The <file> containing the key corresponding to the cert that should be revoked.`,
			},
			cli.StringFlag{
				Name:  "reason",
				Usage: `The <string> representing the reason for which the cert is being revoked.`,
			},
			cli.StringFlag{
				Name:  "reasonCode",
				Value: "",
				Usage: `The <reasonCode> specifies the reason for revocation - chose from a list of
common revocation reasons. If unset, the default is Unspecified.

: <reasonCode> can be a number from 0-9 or a case insensitive string matching
one of the following options:

    **Unspecified**
    :  No reason given (Default -- reasonCode=0).

    **KeyCompromise**
    :  The key is believed to have been compromised (reasonCode=1).

    **CACompromise**
    :  The issuing Certificate Authority itself has been compromised (reasonCode=2).

    **AffiliationChanged**
    :  The certificate contained affiliation information, for example, it may
have been an EV certificate and the associated business is no longer owned by
the same entity (reasonCode=3).

    **Superseded**
    :  The certificate is being replaced (reasonCode=4).

    **CessationOfOperation**
    :  If a CA is decommissioned, no longer to be used, the CA's certificate
should be revoked with this reason code. Do not revoke the CA's certificate if
the CA no longer issues new certificates, yet still publishes CRLs for the
currently issued certificates (reasonCode=5).

    **CertificateHold**
    :  A temporary revocation that indicates that a CA will not vouch for a
certificate at a specific point in time. Once a certificate is revoked with a
CertificateHold reason code, the certificate can then be revoked with another
Reason Code, or unrevoked and returned to use (reasonCode=6).

    **RemoveFromCRL**
    :  If a certificate is revoked with the CertificateHold reason code, it is
possible to "unrevoke" a certificate. The unrevoking process still lists the
certificate in the CRL, but with the reason code set to RemoveFromCRL.
Note: This is specific to the CertificateHold reason and is only used in DeltaCRLs
(reasonCode=8).

    **PrivilegeWithdrawn**
    :  The right to represent the given entity was revoked for some reason
(reasonCode=9).

    **AACompromise**
    :   It is known or suspected that aspects of the AA validated in the
attribute certificate have been compromised (reasonCode=10).
`,
			},
			cli.StringFlag{Name: "local-ca-key", EnvVar: step.IgnoreEnvVar, Usage: "CA certificate selecting the exact local key to block; requires offline mode and reason CACompromise; does not revoke at a parent"},
			cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Existing stopped registry for local CA-key revocation"},
			cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Independently pinned registry configuration for local CA-key revocation"},
			cli.StringFlag{Name: "operation-id", EnvVar: step.IgnoreEnvVar, Usage: "Stable canonical UUID for the local CA-key revocation result"},
			cli.StringFlag{Name: "actor-digest", EnvVar: step.IgnoreEnvVar, Usage: "Non-secret SHA-256 attribution reference for local CA-key revocation"},
			cli.StringFlag{Name: "proof-digest", EnvVar: step.IgnoreEnvVar, Usage: "Non-secret SHA-256 of the protected local revocation mandate"},
			cli.StringFlag{Name: "compromised-component", EnvVar: step.IgnoreEnvVar, Usage: "Optional canonical component SHA-256 within the exact local composite CA key"},
			flags.Token,
			cli.StringSliceFlag{Name: "issuance-id", EnvVar: step.IgnoreEnvVar, Usage: "One canonical issuance UUID for native token, mTLS or SLH holder-proof revocation; the serial must also match"},
			flags.PasswordFile,
			flags.Provisioner,
			flags.ProvisionerPasswordFile,
			flags.CaConfig,
			flags.Offline,
			flags.CaURL,
			flags.Root,
			acmeFlag,
			acmeAccountFileFlag,
			acmeAccountPasswordFileFlag,
			cli.StringFlag{Name: "ca-root", Usage: "Trust anchors for X.509 proof, ACME revocation or CRL verification."},
			cli.BoolFlag{Name: "json", Usage: "Print one JSON recording result, separately identifying the server publication announcement and the verified CRL check."},
			cli.BoolFlag{Name: "check-crl", Usage: "After revocation, verify the issuer CRL at --crl-url or the legacy --ca-url/crl endpoint."},
			cli.StringFlag{Name: "crl-url", EnvVar: step.IgnoreEnvVar, Usage: "Explicit complete HTTP(S) publication URL matching the target certificate; requires --check-crl."},
			cli.StringFlag{Name: "target-chain", Usage: "Leaf-first PEM of the revocation target for --check-crl with a serial."},
			cli.StringFlag{Name: "authority-id", Usage: "Stable logical CA ID for an online SLH proof."},
			cli.StringFlag{Name: "provisioner-id", Usage: "Stable original issuance or X5C provisioner ID for an online SLH proof."},
			cli.BoolFlag{Name: "slh-proof-reference-only", Usage: "Refer to an SLH X5C certificate already indexed by the CA instead of presenting its chain."},
			cli.Int64Flag{Name: "slh-proof-max-jws-bytes", Usage: "Maximum encoded SLH proof JWS size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-csr-bytes", Usage: "Maximum DER size of an SLH proof CSR in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-certificate-bytes", Usage: "Maximum DER size of one SLH proof certificate in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-chain-bytes", Usage: "Maximum total DER size of an SLH proof chain in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-application-bytes", Usage: "Maximum SLH proof application content in bytes."},
			cli.IntFlag{Name: "slh-proof-max-certificates", Usage: "Maximum number of SLH proof certificates."},
			cli.Int64Flag{Name: "slh-proof-max-body-bytes", Usage: "Maximum encoded SLH proof request in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-response-bytes", Usage: "Maximum encoded SLH proof response in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-header-bytes", Usage: "Maximum protected SLH proof header in bytes."},
			cli.DurationFlag{Name: "slh-proof-lifetime", Usage: "Lifetime of an online SLH proof, for example 120s."},
			cli.DurationFlag{Name: "slh-proof-request-timeout", Usage: "Timeout for the online SLH proof HTTP request."},
			flags.Context,
		},
	}
}

func revokeCertificateAction(ctx *cli.Context) error {
	if ctx.IsSet("local-ca-key") {
		return revokeLocalCAKey(ctx)
	}
	for _, name := range []string{"registry-dir", "registry-config", "operation-id", "actor-digest", "proof-digest", "compromised-component"} {
		if ctx.IsSet(name) {
			return errors.Errorf("--%s requires --local-ca-key", name)
		}
	}
	args := ctx.Args()
	serial := args.Get(0)
	certFile, keyFile := ctx.String("cert"), ctx.String("key")
	token := ctx.String("token")
	offline := ctx.Bool("offline")
	if _, err := revokeIssuanceReference(ctx); err != nil {
		return err
	}

	// Validate the reasonCode arg early in the flow.
	reasonCode, err := ReasonCodeToNum(ctx.String("reasonCode"))
	if err != nil {
		return err
	}
	if certFile != "" {
		selected, err := kemLifecycleInput(certFile)
		if err != nil {
			return err
		}
		if selected || ctx.String("acme") != "" {
			if ctx.IsSet("issuance-id") {
				return errors.New("--issuance-id requires native online revocation")
			}
			if ctx.NArg() > 1 {
				return errors.New("ACME revocation accepts at most one serial")
			}
			if serial != "" {
				number, ok := new(big.Int).SetString(serial, 0)
				if !ok {
					return errors.New("ACME revocation serial is invalid")
				}
				serial = number.String()
			}
			return cautils.RevokeWithACMEAccount(ctx, certFile, serial, reasonCode)
		}
	}
	for _, name := range []string{"acme", "acme-account-file", "acme-account-password-file"} {
		if ctx.IsSet(name) || ctx.String(name) != "" {
			return errors.Errorf("--%s requires an ACME certificate and directory", name)
		}
	}
	publication, err := cautils.PreparePublication(ctx, certFile, serial)
	if err != nil {
		return err
	}
	if selected, err := slhRevokeV1(ctx, certFile, keyFile, publication); selected || err != nil {
		return err
	}

	// offline and token are incompatible because the token is generated before
	// the start of the offline CA.
	if offline && token != "" {
		return errs.IncompatibleFlagWithFlag(ctx, "offline", "token")
	}

	// revokeFlow unifies online and offline flows on a single api.
	flow, err := newRevokeFlow(ctx, certFile, keyFile)
	if err != nil {
		return err
	}

	// If cert and key are passed then infer the serial number and certificate
	// that should be revoked.
	if certFile != "" || keyFile != "" {
		// Must be using cert/key flags for mTLS revoke so should be 0 cmd line args.
		if ctx.NArg() > 0 {
			return errors.Errorf("'%s %s --cert <certificate> --key <key>' expects no additional positional arguments", ctx.App.Name, ctx.Command.Name)
		}
		if certFile == "" {
			return errs.RequiredWithFlag(ctx, "key", "cert")
		}
		if keyFile == "" {
			return errs.RequiredWithFlag(ctx, "cert", "key")
		}
		if token != "" {
			return errs.IncompatibleFlagWithFlag(ctx, "cert", "token")
		}
		if serial != "" {
			return errs.IncompatibleFlagWithFlag(ctx, "cert", "serial")
		}
		var cert []*x509.Certificate
		cert, err = pemutil.ReadCertificateBundle(certFile)
		if err != nil {
			return err
		}
		serial = cert[0].SerialNumber.String()
	} else {
		// Must be using serial number so verify that only 1 command line args was given.
		if err := errs.NumberOfArguments(ctx, 1); err != nil {
			return err
		}

		sn, ok := new(big.Int).SetString(serial, 0)
		if !ok {
			return fmt.Errorf("'%s' is not a valid serial number - use a base 10 representation or add a prefix indicating the base", serial)
		}
		serial = sn.String()
		if token == "" {
			// No token and no cert/key pair - so generate a token.
			subject := serial
			if flow.issuanceID != "" {
				subject = flow.issuanceID
			}
			token, err = flow.GenerateToken(ctx, &subject)
			if err != nil {
				return err
			}
		}
	}

	if !publication.Matches(serial) {
		return errors.New("revocation serial differs from --check-crl target")
	}
	flow.publication = publication
	return flow.Revoke(ctx, serial, token)
}

type revokeTokenClaims struct {
	SHA string `json:"sha"`
	jose.Claims
}

type revokeFlow struct {
	issuanceID  string
	publication *cautils.PublicationCheck
	offlineCA   *cautils.OfflineCA
	offline     bool
}

func newRevokeFlow(ctx *cli.Context, certFile, keyFile string) (*revokeFlow, error) {
	var err error
	var offlineClient *cautils.OfflineCA
	issuanceID, err := revokeIssuanceReference(ctx)
	if err != nil {
		return nil, err
	}

	offline := ctx.Bool("offline")
	if offline {
		caConfig := ctx.String("ca-config")
		if caConfig == "" {
			return nil, errs.InvalidFlagValue(ctx, "ca-config", "", "")
		}
		offlineClient, err = cautils.NewOfflineCA(ctx, caConfig)
		if err != nil {
			return nil, err
		}
		if certFile != "" || keyFile != "" {
			if err := offlineClient.VerifyClientCert(certFile, keyFile); err != nil {
				return nil, err
			}
		}
	}

	return &revokeFlow{
		issuanceID: issuanceID,
		offlineCA:  offlineClient,
		offline:    offline,
	}, nil
}

func (f *revokeFlow) getClient(ctx *cli.Context, serial, token string) (cautils.CaClient, error) {
	if f.offline {
		return f.offlineCA, nil
	}

	// Create online client
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return nil, err
	}
	rootFile := ctx.String("root")
	var options []ca.ClientOption

	if token != "" {
		tok, err := jose.ParseSigned(token)
		if err != nil {
			return nil, errors.Wrap(err, "error parsing flag '--token'")
		}
		var claims revokeTokenClaims
		if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
			return nil, errors.Wrap(err, "error parsing flag '--token'")
		}
		expected := serial
		if f.issuanceID != "" {
			expected = f.issuanceID
		}
		if claims.Subject != expected {
			return nil, errors.New("token subject does not match the selected revocation target")
		}

		// Prepare client for bootstrap or provisioning tokens
		if claims.SHA != "" && len(claims.Audience) > 0 && strings.HasPrefix(strings.ToLower(claims.Audience[0]), "http") {
			if caURL == "" {
				caURL = claims.Audience[0]
			}
			if rootFile != "" {
				options = append(options, ca.WithRootFile(rootFile))
			} else {
				options = append(options, ca.WithRootSHA256(claims.SHA))
			}
			ui.PrintSelected("CA", caURL)
			return cautils.NewOnlineClient(ctx, caURL, options...)
		}
	} else if caURL == "" {
		// If there is no token then caURL is required.
		return nil, errs.RequiredFlag(ctx, "ca-url")
	}

	if rootFile == "" {
		rootFile = pki.GetRootCAPath()
		if _, err := os.Stat(rootFile); err != nil {
			return nil, errs.RequiredFlag(ctx, "root")
		}
	}
	options = append(options, ca.WithRootFile(rootFile))

	ui.PrintSelected("CA", caURL)
	return cautils.NewOnlineClient(ctx, caURL, options...)
}

func (f *revokeFlow) GenerateToken(ctx *cli.Context, subject *string) (string, error) {
	// For offline just generate the token
	if f.offline {
		return f.offlineCA.GenerateToken(ctx, cautils.RevokeType, *subject, nil, time.Time{}, time.Time{}, provisioner.TimeDuration{}, provisioner.TimeDuration{})
	}

	// Use online CA to get the provisioners and generate the token
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return "", err
	} else if caURL == "" {
		return "", errs.RequiredUnlessFlag(ctx, "ca-url", "token")
	}

	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return "", errs.RequiredUnlessFlag(ctx, "root", "token")
		}
	}

	if *subject == "" {
		*subject, err = ui.Prompt("What is the Serial Number of the certificate you would like to revoke? (`bigfoot certificate inspect foo.cert`)", ui.WithValidateNotEmpty())
		if err != nil {
			return "", err
		}
	}

	return cautils.NewTokenFlow(ctx, cautils.RevokeType, *subject, nil, caURL, root, time.Time{}, time.Time{}, provisioner.TimeDuration{}, provisioner.TimeDuration{})
}

func (f *revokeFlow) Revoke(ctx *cli.Context, serial, token string) error {
	client, err := f.getClient(ctx, serial, token)
	if err != nil {
		return err
	}

	reason := ctx.String("reason")
	// Convert the reasonCode flag to an OCSP revocation code.
	reasonCode, err := ReasonCodeToNum(ctx.String("reasonCode"))
	if err != nil {
		return err
	}

	var tr http.RoundTripper

	// If token is not provided then set up mTLS client with expected cert and key.
	if token == "" {
		certFile, keyFile := ctx.String("cert"), ctx.String("key")

		certPEMBytes, err := os.ReadFile(certFile)
		if err != nil {
			return errors.Wrap(err, "error reading certificate")
		}
		key, err := pemutil.Read(keyFile)
		if err != nil {
			return errors.Wrap(err, "error parsing key")
		}
		keyBlock, err := pemutil.Serialize(key)
		if err != nil {
			return errors.Wrap(err, "error serializing key")
		}

		cert, err := tls.X509KeyPair(certPEMBytes, pem.EncodeToMemory(keyBlock))
		if err != nil {
			return errors.Wrap(err, "error loading certificate key pair")
		}
		if len(cert.Certificate) == 0 {
			return errors.New("error loading certificate: certificate chain is empty")
		}
		_, servicePair, err := cautils.TransportIdentity(ctx)
		if err != nil {
			return err
		}
		if servicePair != nil && !bytes.Equal(servicePair.Certificate[0], cert.Certificate[0]) {
			return errors.New("peer revocation requires the holder certificate as TLS client identity")
		}
		root := ctx.String("root")
		if root == "" {
			root = pki.GetRootCAPath()
			if _, err = os.Stat(root); err != nil {
				return errs.RequiredUnlessFlag(ctx, "root", "token")
			}
		}
		var rootCAs *x509.CertPool
		rootCAs, err = x509util.ReadCertPool(root)
		if err != nil {
			return err
		}
		tr = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				RootCAs:      rootCAs,
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			},
		}
	}

	req := &api.RevokeRequest{
		IssuanceID: f.issuanceID,
		Serial:     serial,
		Reason:     reason,
		ReasonCode: reasonCode,
		OTT:        token,
		Passive:    true,
	}
	response, err := client.Revoke(req, tr)
	if err != nil {
		return err
	}
	return reportRevocationResponse(ctx, serial, response, f.publication)
}

func reportRevocationResponse(ctx *cli.Context, serial string, response *api.RevokeResponse, publication *cautils.PublicationCheck) error {
	if response == nil || response.Status != "ok" {
		return errors.New("revocation recording unconfirmed; CRL publication unknown")
	}
	if err := reportRevocationReference(ctx, response); err != nil {
		return err
	}
	return publication.ReportWithReference(ctx, serial, response.IssuanceID, response.Published)
}

// RevocationReasonCodes is a map between string reason codes
// to integers as defined in RFC 5280
var RevocationReasonCodes = map[string]int{
	"unspecified":          ocsp.Unspecified,
	"keycompromise":        ocsp.KeyCompromise,
	"cacompromise":         ocsp.CACompromise,
	"affiliationchanged":   ocsp.AffiliationChanged,
	"superseded":           ocsp.Superseded,
	"cessationofoperation": ocsp.CessationOfOperation,
	"certificatehold":      ocsp.CertificateHold,
	"removefromcrl":        ocsp.RemoveFromCRL,
	"privilegewithdrawn":   ocsp.PrivilegeWithdrawn,
	"aacompromise":         ocsp.AACompromise,
}

// ReasonCodeToNum converts a string encoded code to a number.
// 1) "4" -> 4
// 2) "key compromise" -> 1
// 3) "keYComPromIse" -> 1
func ReasonCodeToNum(rc string) (int, error) {
	// default to 0
	if rc == "" {
		return 0, nil
	}

	if code, err := strconv.Atoi(rc); err == nil {
		if code < ocsp.Unspecified || code > ocsp.AACompromise {
			return -1, errors.Errorf("reasonCode out of bounds. Got %d, but want value between %d and %d",
				code, ocsp.Unspecified, ocsp.AACompromise)
		}
		return code, nil
	}

	code, found := RevocationReasonCodes[strings.ToLower(strings.ReplaceAll(rc, " ", ""))]
	if !found {
		return 0, errors.Errorf("unrecognized revocation reason code '%s'", rc)
	}

	return code, nil
}
