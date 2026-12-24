package ca

import (
	"crypto"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func rekeyCertificateCommand() cli.Command {
	return cli.Command{
		Name:   "rekey",
		Action: command.ActionFunc(rekeyCertificateAction),
		Usage:  "rekey a certificate",
		UsageText: `**bigfoot ca rekey** <crt-file> <key-file>
[**--out-cert**=<file>] [**--out-key**=<file>] [**--private-key**=<file>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--password-file**=<file>]
[**--expires-in**=<duration>] [**--force**] [**--exec**=<string>] [**--daemon**]
[**--kms**=<uri>] [**--kty**=<type>] [**--curve**=<curve>] [**--size**=<size>]
[**--expires-in**=<duration>] [**--pid**=<int>] [**--pid-file**=<file>]
[**--signal**=<int>] [**--exec**=<string>] [**--rekey-period**=<duration>]`,
		Description: `
**bigfoot ca rekey** command rekeys the given certificate (with a request to the
certificate authority) and writes the new certificate and private key
to disk - either overwriting <crt-file> and <key-file> positional arguments
or using new files when the **--out-cert**=<file> and **--out-key**=<file>
flags are used.

With the **--daemon** flag the command will periodically update the given
certificate. By default, it will rekey the certificate before 2/3 of the validity
period of the certificate has elapsed. A random jitter is used to avoid multiple
instances running at the same time. The amount of time between rekey and
certificate expiration can be configured using the **--expires-in** flag, or a
fixed period can be set with the **--rekey-period** flag.

The **--daemon** flag can be combined with **--pid**, **--signal**, or **--exec**
to provide certificate reloads on your services.

The **--kms** flag rekeys an existing key in a KMS with another key from the same
KMS. It does not support generating new keys, using the **--daemon** flag, or
rekeying across different KMS instances.

For an ML-DSA certificate, a newly generated key uses the certificate's
ML-DSA-44, ML-DSA-65, or ML-DSA-87 parameter set by default. An explicit
different key type, a different parameter set, or reuse of the old key is
refused before the rekey request. The returned chain must validate against
the selected root before either output is replaced. The **--daemon** flag is
not supported for ML-DSA certificates.

Online rekey of an SLH-DSA certificate or a non-composite subject
issued by a composite CA uses a versioned proof in the POST
body, signed by the old certificate key. Set **--authority-id** and
**--provisioner-id** to the stable IDs configured on the CA. The CSR is
signed by the new key and bound to the proof. **--root** trusts the service
TLS endpoint; **--ca-root** trusts the X.509 issuer. The
**--slh-proof-max-...** flags adjust the client's limits to match the CA.
After the old certificate is indexed, **--slh-proof-reference-only** sends
its thumbprint without presenting the chain; an unknown thumbprint is refused.

A composite signature rekey requires separate, unused destinations for
**--out-cert** and **--out-key**. Each defaults to its input path with the
suffix .new. Neither input is overwritten.

An ML-KEM certificate is rekeyed through a new ACME PoP-01 order using a
fresh key of the same profile. Provide **--acme**, **--acme-account-file**,
**--password-file** for the existing ML-KEM key and **--ca-root** for the
issuer. **--acme-account-password-file** supplies the account password;
without it the CLI prompts. Select **--acme-challenge** for the identity proof. Use **--webroot** or **--standalone** for HTTP-01.
The new private key is encrypted with the existing key password. Provide
**--out-cert** and **--out-key** as unused paths; this flow does not overwrite
the previous certificate or key, including with **--force**. Daemon and
external KMS modes do not apply to this experimental cycle. When the ACME
directory advertises ARI, the command displays its suggested window and
sends the previous certificate's ARI identifier in the new order. The
window is advisory for this manual action. If ARI is unavailable, the command
warns and continues with the verified replacement identifier. A changed
identifier in an order response stops it.

## POSITIONAL ARGUMENTS

<crt-file>
:  The certificate in PEM format that we want to rekey.

<key-file>
:  They key file of the certificate.

## EXAMPLES

Rekey a certificate:
'''
$ bigfoot ca rekey internal.crt internal.key
'''

Rekey a certificate without overwriting the existing certificate and key:
'''
$ bigfoot ca rekey --out-cert out.crt --out-key out.key internal.crt internal.key
'''

Rekey a certificate forcing the overwrite of the previous certificate and key
(overwrites the existing files without prompting):
'''
$ bigfoot ca rekey --force internal.crt internal.key
'''

Rekey a certificate using a KMS, with another from the same KMS:
'''
$ bigfoot ca rekey --private-key 'yubikey:slot-id=9a?pin-value=123456' \
  yubikey.crt 'yubikey:slot-id=82?pin-value=123456'
'''

Rekey a certificate using a KMS with the <--kms> flag:
'''
$ bigfoot ca rekey \
  --kms 'pkcs11:module-path=/usr/local/lib/softhsm/libsofthsm2.so;module-sha256=<SHA-256-DU-MODULE>;token=bigfoot;sign-timeout=30s?pin-source=/run/secrets/pkcs11-pin' \
  --private-key 'pkcs11:id=4002;object=new-certificate-key' pkcs11.crt 'pkcs11:id=4001;object=certificate-key'
'''

'''
$ bigfoot ca rekey --key yubikey:pin-value=123456 --private-key yubikey:slot-id=9a \
  yubikey.crt 'yubikey:slot-id=82
'''

Rekey a certificate providing the <--ca-url> and <--root> flags:
'''
$ bigfoot ca rekey --ca-url https://ca.example.com:9000 \
  --root /path/to/root_ca.crt internal.crt internal.key
Would you like to overwrite internal.crt [Y/n]: y
'''

Rekey a certificate only if it expires within the given time frame:
'''
$ bigfoot ca rekey --expires-in 8h internal.crt internal.key
'''

Rekey the certificate before 2/3 of the validity has passed:
'''
$ bigfoot ca rekey --daemon internal.crt internal.key
'''

Rekey the certificate before 8 hours and 30m of the expiration time:
'''
$ bigfoot ca rekey --daemon --expires-in 8h30m internal.crt internal.key
'''

Rekey the certificate every 16h:
'''
$ bigfoot ca rekey --daemon --rekey-period 16h internal.crt internal.key
'''

Rekey the certificate and reload nginx:
'''
$ bigfoot ca rekey --daemon --exec "nginx -s reload" internal.crt internal.key
'''

Rekey the certificate and convert it to DER:
'''
$ bigfoot ca rekey --daemon --rekey-period 16h \
  --exec "bigfoot certificate format --force --out internal.der internal.crt" \
  internal.crt internal.key
'''

Rekey a certificate using the offline mode, requires the configuration
files, certificates, and keys created with **bigfoot ca init**:
'''
$ bigfoot ca rekey --offline internal.crt internal.key
'''

Rekey the certificate and write it to specified files:
'''
$ bigfoot ca rekey internal.crt internal.key --out-crt foo.crt --out-key foo.key
'''

Rekey the certificate using a given private key:
'''
$ bigfoot ca rekey internal.crt internal.key --private-key foo.key
'''`,
		Flags: []cli.Flag{
			utils.ExpectedEKUFlag(),
			cli.StringFlag{
				Name: "out-cert",
				Usage: `The <file> where the new certificate will be saved to.
Defaults to overwriting the <crt-file> positional argument.`,
			},
			cli.StringFlag{
				Name: "out-key",
				Usage: `The <file> to store the new private key.
Defaults to overwriting the <key-file> positional argument.`,
			},
			cli.StringFlag{
				Name: "private-key",
				Usage: `The <file> containing the private key for rekey-ing the certificate.
By default, a new random key pair will be generated.`,
			},
			cli.StringFlag{
				Name: "expires-in",
				Usage: `The amount of time remaining before certificate expiration,
at which point a rekey should be attempted. The certificate rekey will not
be performed if the time to expiration is greater than the **--expires-in** value.
A random jitter (duration/20) will be added to avoid multiple services hitting the
rekey endpoint at the same time. The <duration> is a sequence of decimal numbers,
each with optional fraction and a unit suffix, such as "300ms", "-1.5h" or "2h45m".
Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".`,
			},
			cli.IntFlag{
				Name: "pid",
				Usage: `The process id to signal after the certificate has been rekeyed. By default the
the SIGHUP (1) signal will be used, but this can be configured with the **--signal**
flag.`,
			},
			cli.StringFlag{
				Name: "pid-file",
				Usage: `The <file> from which to read the process id that will be signaled after the certificate
has been rekeyed. By default the SIGHUP (1) signal will be used, but this can be configured with the **--signal**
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
				Usage: "The <command> to run after the certificate has been rekeyed.",
			},
			cli.BoolFlag{
				Name: "daemon",
				Usage: `Run the rekey command as a daemon, rekeying and overwriting the certificate
periodically. By default the daemon will rekey a certificate before 2/3 of the
time to expiration has elapsed. The period can be configured using the
**--rekey-period** or **--expires-in** flags.`,
			},
			cli.StringFlag{
				Name: "rekey-period",
				Usage: `The period with which to schedule rekeying of the certificate in daemon mode.
Requires the **--daemon** flag. The <duration> is a sequence of decimal numbers,
each with optional fraction and a unit suffix, such as "300ms", "1.5h", or "2h45m".
Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".`,
			},
			flags.KMSUri,
			flags.KTY,
			flags.Curve,
			flags.Size,
			flags.Force,
			flags.Offline,
			flags.PasswordFile,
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
			cli.StringFlag{Name: "ca-root", Usage: "Trusted signing root PEM for verifying the old and replacement chains."},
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
			cli.Int64Flag{Name: "slh-proof-max-response-bytes", Usage: "Maximum encoded SLH rekey response size in bytes."},
			cli.Int64Flag{Name: "slh-proof-max-header-bytes", Usage: "Maximum protected SLH proof JWS header size in bytes."},
			cli.DurationFlag{Name: "slh-proof-lifetime", Usage: "Lifetime of an online SLH proof, for example 120s."},
			cli.DurationFlag{Name: "slh-proof-request-timeout", Usage: "Timeout for the online SLH proof HTTP request; defaults to the CA client timeout."},
			flags.CaURL,
			flags.CaConfig,
		},
	}
}

func rekeyCertificateAction(ctx *cli.Context) error {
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
		if ctx.IsSet("expected-eku") {
			return errors.New("--expected-eku applies to signing certificates only")
		}
		outCert := ctx.String("out-cert")
		outKey := ctx.String("out-key")
		if outCert == "" || outKey == "" {
			return errors.New("ML-KEM rekey requires --out-cert and --out-key at new paths")
		}
		return cautils.KEMCertificateLifecycle(ctx, "rekey", certFile,
			keyFile, outCert, outKey)
	}
	maxCompositeBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	if _, _, selected, err := compositeInputWithLimit(certFile, maxCompositeBytes); err != nil {
		return err
	} else if selected {
		return compositeRekey(ctx, certFile, keyFile)
	}
	maxSLHBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	if _, _, selected, err := slhLifecycleInput(certFile, maxSLHBytes); err != nil {
		return err
	} else if selected {
		return slhRekey(ctx, certFile, keyFile)
	}
	passFile := ctx.String("password-file")
	isDaemon := ctx.Bool("daemon")
	execCmd := ctx.String("exec")
	givenPrivate := ctx.String("private-key")
	kmsURI := ctx.String("kms")

	// For now, if the --kms flag is given, do not allow to generate a new key
	// and write it on disk. We can't use the daemon mode because we
	// cannot generate new keys.
	if kmsURI != "" || cryptoutil.IsKMS(keyFile) {
		switch {
		case givenPrivate == "":
			return errs.RequiredWithFlag(ctx, "kms", "private-key")
		case ctx.IsSet("out-key"):
			return errs.IncompatibleFlagWithFlag(ctx, "kms", "out-key")
		case isDaemon:
			return errs.IncompatibleFlagWithFlag(ctx, "kms", "daemon")
		}
	}

	outCert := ctx.String("out-cert")
	if outCert == "" {
		outCert = certFile
	}
	outKey := ctx.String("out-key")
	if outKey == "" {
		outKey = keyFile
	}

	rootFile := ctx.String("root")
	if rootFile == "" {
		rootFile = pki.GetRootCAPath()
	}

	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return err
	}

	var expiresIn, rekeyPeriod time.Duration
	if s := ctx.String("expires-in"); s != "" {
		if expiresIn, err = time.ParseDuration(s); err != nil {
			return errs.InvalidFlagValue(ctx, "expires-in", s, "")
		}
	}
	if s := ctx.String("rekey-period"); s != "" {
		if rekeyPeriod, err = time.ParseDuration(s); err != nil {
			return errs.InvalidFlagValue(ctx, "rekey-period", s, "")
		}
	}
	if expiresIn > 0 && rekeyPeriod > 0 {
		return errs.IncompatibleFlagWithFlag(ctx, "expires-in", "rekey-period")
	}
	if rekeyPeriod > 0 && !isDaemon {
		return errs.RequiredWithFlag(ctx, "rekey-period", "daemon")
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
	leaf := cert.Leaf
	mlDSAKeyType, err := selectRekeyMLDSAKeyType(ctx, leaf)
	if err != nil {
		return err
	}
	if isDaemon && (mlDSAKeyType != "" || utils.MixedMLDSA(leaf) || ctx.String("ca-root") != "") {
		return errors.New("native ML-DSA and pinned rekey cannot atomically replace both files in daemon mode, use single-run mode and verify the new pair")
	}
	if err := validateRekeyMLDSAExistingSigner(leaf, cert.PrivateKey); err != nil {
		return err
	}

	if leaf.NotAfter.Before(time.Now()) {
		return errors.New("cannot rekey an expired certificate")
	}
	cvp := leaf.NotAfter.Sub(leaf.NotBefore)
	if rekeyPeriod > 0 && rekeyPeriod >= cvp {
		return errors.Errorf("flag '--rekey-period' must be within (lower than) the certificate "+
			"validity period; rekey-period=%v, cert-validity-period=%v", rekeyPeriod, cvp)
	}

	renewer, err := newRenewer(ctx, caURL, cert, rootFile)
	if err != nil {
		return err
	}

	afterRekey := getAfterRenewFunc(pid, signum, execCmd)
	if isDaemon {
		// Force is always enabled when daemon mode is used
		ctx.Set("force", "true")
		next := nextRenewDuration(leaf, expiresIn, rekeyPeriod)
		return renewer.Daemon(outCert, next, expiresIn, rekeyPeriod, afterRekey)
	}

	// Do not rekey if (cert.notAfter - now) > (expiresIn + jitter)
	if expiresIn > 0 {
		//nolint:gosec // The random number below is not being used for crypto.
		jitter := rand.Int63n(int64(expiresIn / 20))
		if d := time.Until(leaf.NotAfter); d > expiresIn+time.Duration(jitter) {
			ui.Printf("certificate not rekeyed: expires in %s\n", d.Round(time.Second))
			return nil
		}
	}

	var signer crypto.Signer
	if givenPrivate == "" {
		kty, crv, size, err := utils.GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size")
		if err != nil {
			return err
		}
		if mlDSAKeyType != "" {
			kty = mlDSAKeyType
		}
		signer, err = keyutil.GenerateSigner(kty, crv, size)
		if err != nil {
			return err
		}
	} else {
		opts := []pemutil.Options{pemutil.WithFilename(givenPrivate)}
		if passFile != "" {
			opts = append(opts, pemutil.WithPasswordFile(passFile))
		}
		signer, err = cryptoutil.CreateSigner(kmsURI, givenPrivate, opts...)
		if err != nil {
			return err
		}
	}
	if err := validateRekeyMLDSASigner(leaf, signer); err != nil {
		return err
	}
	writeKey := ctx.IsSet("out-key") || givenPrivate == ""
	var staged *signatureKey
	if renewer.signingContext != nil {
		if givenPrivate != "" && ctx.IsSet("out-key") || slhLifecyclePathsAlias(outCert, outKey) ||
			slhLifecyclePathsAlias(outCert, keyFile) || slhLifecyclePathsAlias(outKey, certFile) ||
			givenPrivate != "" && slhLifecyclePathsAlias(outCert, givenPrivate) {
			return errors.New("protected rekey requires distinct outputs without copying a supplied key")
		}
		if equal, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || equal.Equal(signer.Public()) {
			return errors.New("protected rekey requires a new key")
		}
		if givenPrivate == "" {
			password, err := slhReadPassword(passFile, maxSLHBytes)
			if err != nil || len(password) == 0 {
				return errors.New("protected rekey requires --password-file")
			}
			defer clear(password)
			if sameCompositePath(outKey, keyFile) && !ctx.Bool("force") {
				confirmed, err := ui.PromptYesNo("Would you like to replace the private key")
				if err != nil || !confirmed {
					return errors.New("the private key was not replaced")
				}
			}
			staged, err = stageSignatureKey(outKey, signer, password, maxSLHBytes, sameCompositePath(outKey, keyFile))
			if err != nil {
				return err
			}
			ui.PrintSelected("Protected replacement key", staged.path)
		}
		writeKey = false
	}
	if _, err := renewer.Rekey(signer, outCert, outKey, writeKey); err != nil {
		return err
	}
	if staged != nil {
		if err := staged.install(); err != nil {
			return err
		}
	}

	ui.PrintSelected("Certificate", outCert)
	// The private key will be written out to disk if:
	// 1) no private key was provided
	// 2) a private key was provided but an outfile for the private key was specified as well
	if givenPrivate == "" || ctx.IsSet("out-key") {
		ui.PrintSelected("Private Key", outKey)
	}
	return afterRekey()
}
