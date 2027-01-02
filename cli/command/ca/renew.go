package ca

import (
	"bytes"
	"context"
	"crypto"
	cryptoRand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/sysutils"
)

func renewCertificateCommand() cli.Command {
	return cli.Command{
		Name:   "renew",
		Action: command.ActionFunc(renewCertificateAction),
		Usage:  "renew a certificate",
		UsageText: `**bigfoot ca renew** <crt-file> <key-file>
[**--mtls**] [**--password-file**=<file>] [**--out**=<file>] [**--expires-in**=<duration>]
[**--force**] [**--pid**=<int>] [**--pid-file**=<file>] [**--signal**=<int>]
[**--exec**=<string>] [**--daemon**] [**--renew-period**=<duration>] [**--kms**=<uri>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]`,
		Description: `
**bigfoot ca renew** command renews the given certificate (with a request to the
certificate authority) and writes the new certificate to disk - either overwriting
<crt-file> or using a new file when the **--out**=<file> flag is used.

With the **--daemon** flag the command will periodically update the given
certificate. By default, it will renew the certificate before 2/3 of the validity
period of the certificate has elapsed. A random jitter is used to avoid multiple
instances running at the same time. The amount of time between renewal and
certificate expiration can be configured using the **--expires-in** flag, or a
fixed period can be set with the **--renew-period** flag.

The **--daemon** flag can be combined with **--pid**, **--signal**, or **--exec**
to provide certificate reloads on your services.

By default, the renew command authenticates to bigfoot-ca using mTLS, except when
the certificate is expired and renewal after expiry is allowed by the CA.

There are scenarios where mTLS is not possible: When bigfoot-ca is behind a layer 7 proxy,
when the server's leaf certificate EKU is not configured for client authentication,
or when the server is a StepCAS RA for an upstream step-ca server.
For these scenarios, use **--mtls=false** to force a flow that uses X5C
token-based authentication.

Online renewal of an SLH-DSA certificate or a non-composite subject
issued by a composite CA uses a versioned proof in the POST
body, signed by the certificate key. Set **--authority-id** and
**--provisioner-id** to the stable IDs configured on the CA. **--root** trusts
the service TLS endpoint; **--ca-root** trusts the X.509 issuer. The
**--slh-proof-max-...** flags adjust the client's proof and response ceilings to
match an explicitly configured authority. This flow does not use SLH mTLS.
After the certificate is indexed, **--slh-proof-reference-only** sends its
thumbprint without presenting the chain; an unknown thumbprint is refused.

An ML-KEM certificate is renewed through a new ACME PoP-01 order using the
same subject key. Provide **--acme**, **--acme-account-file**,
**--password-file** for the ML-KEM key and **--ca-root** for the issuer.
**--acme-account-password-file** supplies the separate account password;
without it the CLI prompts. Select **--acme-challenge** for the identity proof. Use **--webroot** or **--standalone** for HTTP-01.
The account URL and key are read from the encrypted account file and no new
account is registered. Provide **--out** at an unused path: this flow does
not overwrite the previous ML-KEM certificate. Daemon and external KMS modes
do not apply. When the ACME directory advertises ARI, the command displays
the suggested renewal window and sends the previous certificate's ARI
identifier in the new order. The window is advisory for this manual action.
If ARI is unavailable, the command warns and continues with the verified
replacement identifier. A changed identifier in an order response stops it.

## POSITIONAL ARGUMENTS

<crt-file>
:  The certificate in PEM format that we want to renew.

<key-file>
:  They key file of the certificate.

## EXAMPLES

Renew a certificate with the configured CA:
'''
$ bigfoot ca renew internal.crt internal.key
Would you like to overwrite internal.crt [Y/n]: y
'''

Renew a certificate without overwriting the previous certificate:
'''
$ bigfoot ca renew --out renewed.crt internal.crt internal.key
'''

Renew a certificate forcing the overwrite of the previous certificate:
'''
$ bigfoot ca renew --force internal.crt internal.key
'''

Renew a certificate using the token flow instead of mTLS:
'''
$ bigfoot ca renew --mtls=false --force internal.crt internal.key
'''

Renew a certificate which key is in a KMS:
'''
$ bigfoot ca renew yubikey.crt 'yubikey:slot-id=9a?pin-value=123456'
'''

Renew a certificate which key is in a KMS, using the <--kms> flag:
'''
$ bigfoot ca renew \
  --kms 'pkcs11:module-path=/usr/local/lib/softhsm/libsofthsm2.so;module-sha256=<SHA-256-DU-MODULE>;token=bigfoot;sign-timeout=30s?pin-source=/run/secrets/pkcs11-pin' \
  pkcs11.crt 'pkcs11:id=4001;object=certificate-key'
'''

Renew a certificate providing the <--ca-url> and <--root> flags:
'''
$ bigfoot ca renew --ca-url https://ca.example.com:9000 \
  --root /path/to/root_ca.crt internal.crt internal.key
Would you like to overwrite internal.crt [Y/n]: y
'''

Renew skipped because it was too early:
'''
$ bigfoot ca renew --expires-in 8h internal.crt internal.key
certificate not renewed: expires in 10h52m5s
'''

Renew the certificate before 2/3 of the validity has passed:
'''
$ bigfoot ca renew --daemon internal.crt internal.key
'''

Renew the certificate before 8 hours and 30m of the expiration time:
'''
$ bigfoot ca renew --daemon --expires-in 8h30m internal.crt internal.key
'''

Renew the certificate every 16h:
'''
$ bigfoot ca renew --daemon --renew-period 16h internal.crt internal.key
'''

Renew the certificate and reload nginx:
'''
$ bigfoot ca renew --daemon --exec "nginx -s reload" internal.crt internal.key
'''

Renew the certificate and convert it to DER:
'''
$ bigfoot ca renew --daemon --renew-period 16h \
  --exec "bigfoot certificate format --force --out internal.der internal.crt" \
  internal.crt internal.key
'''

Renew a certificate using the offline mode, requires the configuration
files, certificates, and keys created with **bigfoot ca init**:
'''
$ bigfoot ca renew --offline internal.crt internal.key
'''`,
		Flags: []cli.Flag{
			utils.ExpectedEKUFlag(),
			cli.BoolTFlag{
				Name: "mtls",
				Usage: `Use mTLS to renew a certificate. Use --mtls=false to force the token
authorization flow instead.`,
			},
			flags.CaConfig,
			flags.Force,
			flags.Offline,
			flags.PasswordFile,
			flags.KMSUri,
			cli.StringFlag{
				Name:  "out,output-file",
				Usage: "The new certificate <file> path. Defaults to overwriting the <crt-file> positional argument",
			},
			cli.StringFlag{
				Name: "expires-in",
				Usage: `The amount of time remaining before certificate expiration,
at which point a renewal should be attempted. The certificate renewal will not
be performed if the time to expiration is greater than the **--expires-in** value.
A random jitter (duration/20) will be added to avoid multiple services hitting the
renew endpoint at the same time. The <duration> is a sequence of decimal numbers,
each with optional fraction and a unit suffix, such as "300ms", "-1.5h" or "2h45m".
Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".`,
			},
			cli.IntFlag{
				Name: "pid",
				Usage: `The process id to signal after the certificate has been renewed. By default the
the SIGHUP (1) signal will be used, but this can be configured with the **--signal**
flag.`,
			},
			cli.StringFlag{
				Name: "pid-file",
				Usage: `The <file> from which to read the process id that will be signaled after the certificate
has been renewed. By default the SIGHUP (1) signal will be used, but this can be configured with the **--signal**
flag.`,
			},
			cli.IntFlag{
				Name: "signal",
				Usage: `The signal <number> to send to the selected PID, so it can reload the
configuration and load the new certificate. Default value is SIGHUP (1)`,
				Value: int(syscall.SIGHUP),
			},
			cli.StringFlag{
				Name:  "exec",
				Usage: "The <command> to run after the certificate has been renewed.",
			},
			cli.BoolFlag{
				Name: "daemon",
				Usage: `Run the renew command as a daemon, renewing and overwriting the certificate
periodically. By default the daemon will renew a certificate before 2/3 of the
time to expiration has elapsed. The period can be configured using the
**--renew-period** or **--expires-in** flags.`,
			},
			cli.StringFlag{
				Name: "renew-period",
				Usage: `The period with which to schedule renewals of the certificate in daemon mode.
Requires the **--daemon** flag. The <duration> is a sequence of decimal numbers,
each with optional fraction and a unit suffix, such as "300ms", "1.5h", or "2h45m".
Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".`,
			},
			flags.CaURL,
			flags.Root,
			acmeFlag,
			cli.StringFlag{Name: "order-file", Usage: "Private output file for the KEM replacement order URL."},
			acmeAccountFileFlag,
			acmeAccountPasswordFileFlag,
			acmeStandaloneFlag,
			acmeWebrootFlag,
			acmeHTTPListenFlag,
			acmeChallengeFlag,
			acmeTLSALPNListenFlag,
			successorRootFlag,
			cli.StringFlag{Name: "ca-root", Usage: "Trusted signing root PEM for verifying the old and renewed chains."},
			cli.StringFlag{Name: "authority-id", Usage: "Stable logical CA ID for an online v1 proof."},
			cli.StringFlag{Name: "provisioner-id", Usage: "Stable authorizing provisioner ID for an online v1 proof."},
			cli.BoolFlag{Name: "slh-proof-reference-only", Usage: "Refer to an SLH certificate already indexed by the CA instead of presenting its chain."},
			cli.Int64Flag{Name: "slh-proof-max-jws-bytes", Usage: "Maximum encoded SLH proof JWS size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-csr-bytes", Usage: "Maximum DER size of an SLH proof CSR in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-certificate-bytes", Usage: "Maximum DER size of one presented SLH proof certificate in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-chain-bytes", Usage: "Maximum total DER size of the presented SLH proof chain in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-application-bytes", Usage: "Maximum decoded SLH proof application content size in bytes."},
			cli.IntFlag{Name: "slh-proof-max-certificates", Usage: "Maximum number of presented SLH proof certificates."},
			cli.Int64Flag{Name: "slh-proof-max-body-bytes", Usage: "Maximum encoded SLH proof request size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-response-bytes", Usage: "Maximum encoded SLH renewal response size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-header-bytes", Usage: "Maximum protected SLH proof JWS header size in bytes."},
			cli.DurationFlag{Name: "slh-proof-lifetime", Usage: "Lifetime of an online SLH proof, for example 120s."},
			cli.DurationFlag{Name: "slh-proof-request-timeout", Usage: "Timeout for the online SLH proof HTTP request; defaults to the CA client timeout."},
			flags.Context,
		},
	}
}

func renewCertificateAction(ctx *cli.Context) error {
	if _, err := utils.ExpectedEKUs(ctx); err != nil {
		return err
	}
	err := errs.NumberOfArguments(ctx, 2)
	if err != nil {
		return err
	}

	args := ctx.Args()
	certFile := args.Get(0)
	keyFile := args.Get(1)
	// A KEM subject can carry an RFC 10073 issuer signature. Select its
	// PoP lifecycle by subject SPKI before probing signature certificates.
	if selected, err := kemLifecycleInput(certFile); err != nil {
		return err
	} else if selected {
		if ctx.IsSet("successor-ca-root") {
			return errors.New("--successor-ca-root is unavailable for ML-KEM")
		}
		if ctx.IsSet("expected-eku") {
			return errors.New("--expected-eku applies to signing certificates only")
		}
		out := ctx.String("out")
		if out == "" {
			return errors.New("ML-KEM renew requires --out at a new certificate path")
		}
		return cautils.KEMCertificateLifecycle(ctx, "renew", certFile,
			keyFile, out, "")
	}
	maxCompositeBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	if _, _, selected, err := compositeInputWithLimit(certFile, maxCompositeBytes); err != nil {
		return err
	} else if selected {
		if ctx.IsSet("successor-ca-root") {
			return errors.New("--successor-ca-root is unavailable for composite proofs")
		}
		return compositeRenew(ctx, certFile, keyFile)
	}
	maxSLHBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	if _, _, selected, err := slhLifecycleInput(certFile, maxSLHBytes); err != nil {
		return err
	} else if selected {
		if ctx.IsSet("successor-ca-root") {
			return errors.New("--successor-ca-root is unavailable for SLH proofs")
		}
		return slhRenew(ctx, certFile, keyFile)
	}
	passFile := ctx.String("password-file")
	isDaemon := ctx.Bool("daemon")
	execCmd := ctx.String("exec")
	kmsURI := ctx.String("kms")

	outFile := ctx.String("out")
	if outFile == "" {
		outFile = certFile
	}

	rootFile := ctx.String("root")
	if rootFile == "" {
		rootFile = pki.GetRootCAPath()
	}

	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return err
	}

	var expiresIn, renewPeriod time.Duration
	if s := ctx.String("expires-in"); s != "" {
		if expiresIn, err = time.ParseDuration(s); err != nil {
			return errs.InvalidFlagValue(ctx, "expires-in", s, "")
		}
	}
	if s := ctx.String("renew-period"); s != "" {
		if renewPeriod, err = time.ParseDuration(s); err != nil {
			return errs.InvalidFlagValue(ctx, "renew-period", s, "")
		}
	}
	if expiresIn > 0 && renewPeriod > 0 {
		return errs.IncompatibleFlagWithFlag(ctx, "expires-in", "renew-period")
	}
	if renewPeriod > 0 && !isDaemon {
		return errs.RequiredWithFlag(ctx, "renew-period", "daemon")
	}

	if ctx.IsSet("pid") && ctx.IsSet("pid-file") {
		return errs.MutuallyExclusiveFlags(ctx, "pid", "pid-file")
	}
	pid := ctx.Int("pid")
	if ctx.IsSet("pid") && pid <= 0 {
		return errs.InvalidFlagValue(ctx, "pid", strconv.Itoa(pid), "")
	}

	pidFile := ctx.String("pid-file")
	if pidFile != "" {
		pidB, err := os.ReadFile(pidFile)
		if err != nil {
			return errs.FileError(err, pidFile)
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(pidB)))
		if err != nil {
			return errs.Wrap(err, "error converting %s to integer process id", pidB)
		}
		if pid <= 0 {
			return errs.InvalidFlagValue(ctx, "pid-file", strconv.Itoa(pid), "")
		}
	}

	signum := ctx.Int("signal")
	if ctx.IsSet("signal") && signum <= 0 {
		return errs.InvalidFlagValue(ctx, "signal", strconv.Itoa(signum), "")
	}

	cert, err := tlsLoadX509KeyPair(kmsURI, certFile, keyFile, passFile)
	if err != nil {
		return err
	}

	cvp := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
	if renewPeriod > 0 && renewPeriod >= cvp {
		return errors.Errorf("flag '--renew-period' must be within (lower than) the certificate "+
			"validity period; renew-period=%v, cert-validity-period=%v", renewPeriod, cvp)
	}
	if expiresIn > cvp {
		return errors.Errorf("flag '--expires-in' must be within (lower than) the certificate "+
			"validity period; expires-in=%v, cert-validity-period=%v", expiresIn, cvp)
	}

	renewer, err := newRenewer(ctx, caURL, cert, rootFile)
	if err != nil {
		return err
	}

	afterRenew := getAfterRenewFunc(pid, signum, execCmd)
	if isDaemon {
		// Force is always enabled when daemon mode is used
		ctx.Set("force", "true")
		next := nextRenewDuration(cert.Leaf, expiresIn, renewPeriod)
		return renewer.Daemon(outFile, next, expiresIn, renewPeriod, afterRenew)
	}

	// Do not renew if (cert.notAfter - now) > (expiresIn + jitter)
	if expiresIn > 0 {
		//nolint:gosec // The random number below is not being used for crypto.
		jitter := rand.Int63n(int64(expiresIn / 20))
		if d := time.Until(cert.Leaf.NotAfter); d > expiresIn+time.Duration(jitter) {
			ui.Printf("certificate not renewed: expires in %s\n", d.Round(time.Second))
			return nil
		}
	}

	if _, err := renewer.Renew(outFile); err != nil {
		return err
	}

	ui.Printf("Your certificate has been saved in %s.\n", outFile)
	return afterRenew()
}

func nextRenewDuration(leaf *x509.Certificate, expiresIn, renewPeriod time.Duration) time.Duration {
	if renewPeriod > 0 {
		// Renew now if it will be expired in renewPeriod
		if (time.Until(leaf.NotAfter) - renewPeriod) <= 0 {
			return 0
		}
		return renewPeriod
	}

	period := leaf.NotAfter.Sub(leaf.NotBefore)
	if expiresIn == 0 {
		expiresIn = period / 3
	}

	switch d := time.Until(leaf.NotAfter) - expiresIn; {
	case d <= 0:
		return 0
	case d < period/20:
		//nolint:gosec // The random number below is not being used for crypto.
		return time.Duration(rand.Int63n(int64(d)))
	default:
		//nolint:gosec // The random number below is not being used for crypto.
		n := rand.Int63n(int64(period / 20))
		d -= time.Duration(n)
		return d
	}
}

func getAfterRenewFunc(pid, signum int, execCmd string) func() error {
	return func() error {
		if err := runKillPid(pid, signum); err != nil {
			return err
		}
		return runExecCmd(execCmd)
	}
}

func runKillPid(pid, signum int) error {
	if pid == 0 {
		return nil
	}
	if err := sysutils.Kill(pid, syscall.Signal(signum)); err != nil {
		return errors.Wrapf(err, "kill %d with signal %d failed", pid, signum)
	}
	return nil
}

func runExecCmd(execCmd string) error {
	execCmd = strings.TrimSpace(execCmd)
	if execCmd == "" {
		return nil
	}
	parts := strings.Split(execCmd, " ")
	//nolint:gosec // arguments controlled by step.
	cmd := exec.Command(parts[0], parts[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

type renewer struct {
	resultWriter   io.Writer
	signingContext *cli.Context
	successorRoot  []byte
	expectedUsages []x509.ExtKeyUsage
	client         cautils.CaClient
	transport      *http.Transport
	key            crypto.PrivateKey
	offline        bool
	cert           tls.Certificate
	caURL          *url.URL
	mtls           bool
}

func newRenewer(ctx *cli.Context, caURL string, cert tls.Certificate, rootFile string) (*renewer, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("error loading certificate: certificate chain is empty")
	}

	if err := utils.PreserveExpectedEKUs(ctx, cert.Leaf); err != nil {
		return nil, err
	}
	expectedUsages, err := utils.ExpectedEKUs(ctx)
	if err != nil {
		return nil, err
	}
	successorRoot, err := requestedSuccessorRoot(ctx)
	if err != nil {
		return nil, err
	}
	var signingContext *cli.Context
	if utils.MixedMLDSA(cert.Leaf) || ctx.String("ca-root") != "" {
		if ctx.String("ca-root") == "" || len(cert.Certificate) < 2 {
			return nil, errors.New("mixed lifecycle requires --ca-root and a certificate bundle with its issuer")
		}
		signingContext = ctx
		at := time.Now()
		if !at.Before(cert.Leaf.NotAfter) {
			at = cert.Leaf.NotAfter.Add(-time.Second)
		}
		if err := validateSLHResponseSPKIAt(ctx, cert.Leaf.RawSubjectPublicKeyInfo, compositeAPIResponse(cert.Certificate), at); err != nil {
			return nil, err
		}
	}
	rootCAs, err := x509util.ReadCertPool(rootFile)
	if err != nil {
		return nil, err
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			RootCAs:    rootCAs,
			MinVersion: tls.VersionTLS12,
		},
	}

	if time.Now().Before(cert.Leaf.NotAfter) {
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}

	var client cautils.CaClient
	offline := ctx.Bool("offline")
	if offline {
		caConfig := ctx.String("ca-config")
		if caConfig == "" {
			return nil, errs.InvalidFlagValue(ctx, "ca-config", "", "")
		}
		client, err = cautils.NewOfflineCA(ctx, caConfig)
		if err != nil {
			return nil, err
		}
	} else {
		origin, pair, loadErr := cautils.TransportIdentity(ctx)
		if loadErr != nil {
			return nil, loadErr
		}
		if pair == nil {
			client, err = ca.NewClient(caURL, ca.WithNoDefaultIdentity(), ca.WithTransport(tr))
		} else {
			// Peer-based operations select the leaf from TLS. An unrelated
			// service credential is valid only with a separate renewal proof.
			if (ctx.Command.Name == "rekey" || ctx.Bool("mtls") && time.Now().Before(cert.Leaf.NotAfter)) && !bytes.Equal(pair.Certificate[0], cert.Certificate[0]) {
				return nil, errors.New("peer authentication requires the holder certificate; for token renewal use --mtls=false")
			}
			service := tr.Clone()
			service.TLSClientConfig.Certificates = nil
			client, err = ca.NewClient(caURL, ca.WithTransport(service), ca.WithNoDefaultIdentity(), ca.WithTransportIdentity(origin, *pair))
		}
		if err != nil {
			return nil, err
		}
	}

	u, err := url.Parse(client.GetCaURL())
	if err != nil {
		return nil, errors.Errorf("error parsing CA URL: %s", client.GetCaURL())
	}

	return &renewer{
		resultWriter:   ctx.App.Writer,
		signingContext: signingContext,
		successorRoot:  successorRoot,
		expectedUsages: expectedUsages,
		client:         client,
		transport:      tr,
		key:            cert.PrivateKey,
		offline:        offline,
		cert:           cert,
		caURL:          u,
		mtls:           ctx.Bool("mtls"),
	}, nil
}

func (r *renewer) Renew(outFile string) (resp *api.SignResponse, err error) {
	if err := validateRekeyMLDSAExistingSigner(r.cert.Leaf, r.cert.PrivateKey); err != nil {
		return nil, err
	}
	if !r.mtls || time.Now().After(r.cert.Leaf.NotAfter) {
		resp, err = r.RenewWithToken(r.cert)
	} else {
		resp, err = r.client.Renew(r.transport)
	}
	if err != nil {
		return nil, errors.Wrap(err, "error renewing certificate")
	}
	defer func(received *api.SignResponse) {
		err = cautils.ReportIssuanceResult(r.resultWriter, received, err)
	}(resp)
	if resp == nil {
		return nil, errors.New("renew response is missing")
	}

	if len(resp.CertChainPEM) == 0 {
		resp.CertChainPEM = []api.Certificate{resp.ServerPEM, resp.CaPEM}
	}
	var data []byte
	for _, certPEM := range resp.CertChainPEM {
		pemblk, err := pemutil.Serialize(certPEM.Certificate)
		if err != nil {
			return nil, errors.Wrap(err, "error serializing certificate PEM")
		}
		data = append(data, pem.EncodeToMemory(pemblk)...)
	}
	if r.signingContext != nil {
		if err := r.verifyIssuedSignature(resp, r.cert.Leaf.RawSubjectPublicKeyInfo); err != nil {
			return nil, err
		}
		return resp, writeRekeyFiles(outFile, data, "", nil)
	}
	if err := validateNativeReplacement(r.expectedUsages, r.cert.Leaf, r.cert.Leaf.RawSubjectPublicKeyInfo, resp, r.transport.TLSClientConfig.RootCAs); err != nil {
		return nil, err
	}
	if handled, err := persistMLDSARenew(r.cert.Leaf, r.transport.TLSClientConfig.RootCAs, resp, r.cert.PrivateKey, outFile, data); handled {
		if err != nil {
			return nil, err
		}
		return resp, nil
	}
	if err := fileutil.WriteFile(outFile, data, 0o600); err != nil {
		return nil, errs.FileError(err, outFile)
	}

	return resp, nil
}

func (r *renewer) Rekey(priv any, outCert, outKey string, writePrivateKey bool) (result *api.SignResponse, resultErr error) {
	csrBytes, err := x509.CreateCertificateRequest(cryptoRand.Reader, &x509.CertificateRequest{}, priv)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Rekey(&api.RekeyRequest{CsrPEM: api.NewCertificateRequest(csr)}, r.transport)
	if err != nil {
		return nil, errors.Wrap(err, "error rekeying certificate")
	}
	defer func() { resultErr = cautils.ReportIssuanceResult(r.resultWriter, resp, resultErr) }()
	if resp == nil {
		return nil, errors.New("rekey response is missing")
	}
	if len(resp.CertChainPEM) == 0 {
		resp.CertChainPEM = []api.Certificate{resp.ServerPEM, resp.CaPEM}
	}
	var data []byte
	for _, certPEM := range resp.CertChainPEM {
		pemblk, err := pemutil.Serialize(certPEM.Certificate)
		if err != nil {
			return nil, errors.Wrap(err, "error serializing certificate PEM")
		}
		data = append(data, pem.EncodeToMemory(pemblk)...)
	}
	if r.signingContext != nil {
		if writePrivateKey {
			return nil, errors.New("the replacement key must be protected before rekey")
		}
		if err := r.verifyIssuedSignature(resp, csr.RawSubjectPublicKeyInfo); err != nil {
			return nil, err
		}
		return resp, writeRekeyFiles(outCert, data, "", nil)
	}
	if err := validateNativeReplacement(r.expectedUsages, r.cert.Leaf, csr.RawSubjectPublicKeyInfo, resp, r.transport.TLSClientConfig.RootCAs); err != nil {
		return nil, err
	}
	if handled, err := persistMLDSARekey(r.cert.Leaf, r.transport.TLSClientConfig.RootCAs, resp, priv, outCert, outKey, writePrivateKey, data); handled {
		if err != nil {
			return nil, err
		}
		return resp, nil
	}
	if err := fileutil.WriteFile(outCert, data, 0o600); err != nil {
		return nil, errs.FileError(err, outCert)
	}
	if writePrivateKey {
		_, err = pemutil.Serialize(priv, pemutil.ToFile(outKey, 0o600))
		if err != nil {
			return nil, err
		}
	}

	return resp, nil
}

// RenewAndPrepareNext renews the cert and prepares the cert for it's next renewal.
// NOTE: this function logs each time the certificate is successfully renewed.
func (r *renewer) RenewAndPrepareNext(outFile string, expiresIn, renewPeriod time.Duration) (time.Duration, error) {
	infoLog := log.New(os.Stdout, "INFO: ", log.LstdFlags)

	resp, err := r.Renew(outFile)
	if err != nil {
		return 0, err
	}

	x509Chain, err := pemutil.ReadCertificateBundle(outFile)
	if err != nil {
		return 0, errs.Wrap(err, "error reading certificate chain")
	}
	x509ChainBytes := make([][]byte, len(x509Chain))
	for i, c := range x509Chain {
		x509ChainBytes[i] = c.Raw
	}

	cert := tls.Certificate{
		Certificate: x509ChainBytes,
		PrivateKey:  r.key,
		Leaf:        x509Chain[0],
	}
	if len(cert.Certificate) == 0 {
		return 0, errors.New("error loading certificate: certificate chain is empty")
	}

	// Prepare next transport
	r.cert = cert
	r.transport.TLSClientConfig.Certificates = []tls.Certificate{cert}

	// Get next renew duration
	next := nextRenewDuration(resp.ServerPEM.Certificate, expiresIn, renewPeriod)
	infoLog.Printf("%s certificate renewed, next in %s", resp.ServerPEM.Certificate.Subject.CommonName, next.Round(time.Second))
	return next, nil
}

func (r *renewer) Daemon(outFile string, next, expiresIn, renewPeriod time.Duration, afterRenew func() error) error {
	return runSLHDaemon(context.Background(), next, func() (time.Duration, error) {
		following, err := r.RenewAndPrepareNext(outFile, expiresIn, renewPeriod)
		if err != nil {
			return 0, err
		}
		return following, afterRenew()
	})
}

// RenewWithToken creates an authorization token with the given certificate and
// attempts to renew the given certificate. It can be used to renew expired
// certificates.
func (r *renewer) RenewWithToken(cert tls.Certificate) (*api.SignResponse, error) {
	if len(cert.Certificate) > 0 && utils.SLHCertificateOID(cert.Certificate[0]) {
		return nil, errors.New("SLH renewal requires the versioned application proof")
	}
	claims, err := token.NewClaims(
		token.WithAudience(r.caURL.ResolveReference(&url.URL{Path: "/renew"}).String()),
		token.WithIssuer("step-ca-client/1.0"),
		token.WithSubject(cert.Leaf.Subject.CommonName),
	)
	if err != nil {
		return nil, errors.Wrap(err, "error creating authorization token")
	}
	var x5c []string
	for _, b := range cert.Certificate {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(b))
	}
	if claims.ExtraHeaders == nil {
		claims.ExtraHeaders = make(map[string]any)
	}
	claims.ExtraHeaders[jose.X5cInsecureKey] = x5c

	tok, err := claims.Sign("", cert.PrivateKey)
	if err != nil {
		return nil, errors.Wrap(err, "error signing authorization token")
	}

	// Remove existing certificate from the transport. And close keep-alive
	// connections. When daemon is used we don't want to re-use the connection
	// that did not include a certificate.
	r.transport.TLSClientConfig.Certificates = nil
	defer r.transport.CloseIdleConnections()

	return r.client.RenewWithToken(tok)
}

func tlsLoadX509KeyPair(kms, certFile, keyFile, passFile string) (tls.Certificate, error) {
	x509Chain, err := pemutil.ReadCertificateBundle(certFile)
	if err != nil {
		return tls.Certificate{}, errs.Wrap(err, "error reading certificate chain")
	}
	x509ChainBytes := make([][]byte, len(x509Chain))
	for i, c := range x509Chain {
		x509ChainBytes[i] = c.Raw
	}

	opts := []pemutil.Options{pemutil.WithFilename(keyFile)}
	if passFile != "" {
		opts = append(opts, pemutil.WithPasswordFile(passFile))
	}
	signer, err := cryptoutil.CreateSigner(kms, keyFile, opts...)
	if err != nil {
		return tls.Certificate{}, errs.Wrap(err, "error loading private key")
	}
	return tls.Certificate{
		Certificate: x509ChainBytes,
		PrivateKey:  signer,
		Leaf:        x509Chain[0],
	}, nil
}
