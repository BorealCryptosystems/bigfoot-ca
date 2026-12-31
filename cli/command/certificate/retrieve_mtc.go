// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const (
	mtcDefaultOrderMaxBytes      int64 = 1 << 20
	mtcDefaultAccountKeyMaxBytes int64 = 256 << 10
)

func soleMTCAlternateURL(bundle ca.MTCBundle) (string, error) {
	if bundle.AlternateError != nil {
		return "", errors.New("MTC alternative Link is invalid")
	}
	if len(bundle.AlternateURLs) == 0 {
		return "", errors.New("MTC order has no landmark-relative alternative")
	}
	if len(bundle.AlternateURLs) != 1 || bundle.AlternateURLs[0] == "" {
		return "", errors.New("MTC order has ambiguous landmark-relative alternatives")
	}
	return bundle.AlternateURLs[0], nil
}

func mtcDistributionFlags() []cli.Flag {
	return append(cautils.TransportFlags(), []cli.Flag{
		cli.BoolFlag{Name: "public", Usage: "Use the pinned v2 public MTC policy and HTTPS distribution"},
		cli.StringFlag{Name: "representation", Value: "standalone", Usage: "standalone or landmark-relative"},
		cli.StringFlag{Name: "root", Usage: "PEM root for the ACME service TLS connection"},
		cli.StringFlag{Name: "trust-policy", Usage: "Independent versioned MTC trust policy JSON"},
		cli.StringFlag{Name: "trust-state-config", Usage: "Durable MTC trust configuration state for landmark-relative validation"},
		cli.StringFlag{Name: "trust-state-anchor", Usage: "Separate antirollback state for landmark-relative validation"},
		cli.StringFlag{Name: "distribution-url", Usage: "Pinned HTTPS origin of the private MTC distribution service"},
		cli.StringFlag{Name: "distribution-root", Usage: "TLS root PEM for the distribution service"},
		cli.StringFlag{Name: "distribution-client-cert", Usage: "mTLS client certificate PEM for distribution"},
		cli.StringFlag{Name: "distribution-client-key", Usage: "mTLS client private key PEM for distribution"},
		cli.StringFlag{Name: "distribution-timeout", Usage: "Required total distribution operation timeout, e.g. 30s"},
		cli.StringFlag{Name: "max-checkpoint-age", Usage: "Required maximum age of a signed checkpoint"},
		cli.StringFlag{Name: "max-future-skew", Usage: "Required maximum positive clock skew for a signed checkpoint"},
		cli.Int64Flag{Name: "max-checkpoint-bytes", Usage: "Required maximum checkpoint response bytes"},
		cli.Int64Flag{Name: "max-landmark-bytes", Usage: "Required maximum landmark list bytes"},
		cli.IntFlag{Name: "max-active-landmarks", Usage: "Required maximum active landmarks"},
		cli.IntFlag{Name: "max-tile-requests", Usage: "Required maximum tile requests per validation"},
		cli.Int64Flag{Name: "max-entry-bundle-bytes", Value: 256 * (65535 + 2), Usage: "Maximum decoded C2SP entry bundle bytes"},
	}...)
}

func retrieveMTCCommand() cli.Command {
	return cli.Command{
		Name:      "retrieve-mtc",
		Usage:     "retrieve and verify a completed MTC ACME order",
		UsageText: "bigfoot certificate retrieve-mtc <directory-url> <account-url> <account-key-file> <order-url> <certificate-file> --root <tls-root> --trust-policy <file>",
		Description: `Resume an existing ACME order with its original account key. The
command reads the order and certificate through signed POST-as-GET requests,
then verifies the selected MTC proof against an independently supplied
trust policy before creating the output file. A processing order can be retried
later with the same account key and order URL. The output file must not exist.`,
		Action: retrieveMTCAction,
		Flags: append(append(mtcDistributionFlags(), mtcGenerationRetrieveFlags()...), []cli.Flag{
			cli.StringFlag{Name: "password-file", Usage: "Password file for an encrypted account key"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file size in bytes"},
			cli.Int64Flag{Name: "max-account-key-bytes", Value: mtcDefaultAccountKeyMaxBytes, Usage: "Maximum encoded account key file size in bytes"},
			cli.Int64Flag{Name: "max-order-bytes", Value: mtcDefaultOrderMaxBytes, Usage: "Maximum encoded ACME order response size in bytes"},
			cli.Int64Flag{Name: "max-input-bytes", Usage: "Maximum encoded certificate response size in bytes; zero derives a bound from the trust policy"},
		}...),
	}
}

func retrieveMTCAction(ctx *cli.Context) (result error) {
	if ctx.NArg() != 5 || ctx.String("root") == "" ||
		ctx.String("trust-policy") == "" {
		return errors.New("retrieve-mtc requires five arguments, --root and --trust-policy")
	}
	if !ctx.Bool("generation") {
		if err := rejectMTCOptions(ctx, "requires --generation", "instance-pin", "instance-pin-sha256", "trust-lock-timeout", "crl-file", "log-number", "source"); err != nil {
			return err
		}
		if err := validateMTCDistributionOptions(ctx); err != nil {
			return err
		}
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	operation, cancel := cautils.CommandContext()
	defer cancel()
	keyLimit := ctx.Int64("max-account-key-bytes")
	orderLimit := ctx.Int64("max-order-bytes")
	if policyLimit <= 0 || policyLimit >= math.MaxInt ||
		keyLimit <= 0 || keyLimit >= math.MaxInt ||
		orderLimit <= 0 || orderLimit >= math.MaxInt {
		return errors.New("invalid MTC input size limit")
	}
	policyBytes, err := readBoundedMTCFile(ctx.String("trust-policy"), policyLimit)
	if err != nil {
		return fmt.Errorf("read MTC trust policy: %w", err)
	}
	if ctx.Bool("generation") {
		return retrieveMTCGeneration(operation, ctx, policyBytes, int(policyLimit))
	}
	var trust mtccert.Trust
	if ctx.Bool("public") {
		_, trust, err = transport.DecodePublicTrustPolicyV2(
			policyBytes, time.Now().UTC(), int(policyLimit))
	} else {
		trust, err = transport.DecodeTrustPolicy(policyBytes,
			time.Now().UTC(), int(policyLimit))
	}
	if err != nil {
		return fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	representation := ctx.String("representation")
	if representation != "standalone" && representation != "landmark-relative" {
		return errors.New("invalid MTC certificate representation")
	}
	var relative *relativeMTCReader
	var publicReader transport.PublicDistributionClient
	if ctx.Bool("public") {
		state, reader, err := openPublicMTCReader(ctx, policyBytes, trust)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		publicReader = reader
	} else if representation == "landmark-relative" {
		relative, err = openRelativeMTCReader(ctx, trust, int(policyLimit))
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, relative.close()) }()
		trust = relative.trust
	}
	bundleLimit := ctx.Int64("max-input-bytes")
	if bundleLimit == 0 {
		bundleLimit, err = defaultMTCInputLimit(trust)
		if err != nil {
			return err
		}
	}
	if bundleLimit <= 0 || bundleLimit >= math.MaxInt {
		return errors.New("invalid MTC certificate response limit")
	}
	client, bundle, err := fetchMTCOrderBundle(operation, ctx, bundleLimit)
	if err != nil {
		return err
	}
	if ctx.Bool("public") {
		return retrievePublicMTCBundle(operation, publicReader, client, bundle,
			bundleLimit, trust, representation,
			ctx.Args().Get(4))
	}
	if relative != nil {
		return retrieveRelativeMTCBundle(operation, client, bundle, bundleLimit,
			relative, ctx.Args().Get(4))
	}
	return writeVerifiedMTCBundle(bundle.PEM, trust, ctx.Args().Get(4))
}

// Fetch only the existing order with its original account. This helper creates
// no order and never repeats an issuance effect.
func fetchMTCOrderBundle(operation context.Context, ctx *cli.Context, bundleLimit int64) (*ca.ACMEClient, ca.MTCBundle, error) {
	accountKey, err := readMTCAccountKey(ctx.Args().Get(2),
		ctx.String("password-file"), ctx.Int64("max-account-key-bytes"))
	if err != nil {
		return nil, ca.MTCBundle{}, err
	}
	options, err := cautils.TransportOptions(ctx, ctx.Args().First(), ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return nil, ca.MTCBundle{}, err
	}
	client, err := ca.OpenACMEClientWithAccountKeyContext(operation, ctx.Args().First(),
		ctx.Args().Get(1), accountKey, options...)
	if err != nil {
		return nil, ca.MTCBundle{}, fmt.Errorf("open ACME account: %w", err)
	}
	order, err := client.FetchMTCOrderContext(operation, ctx.Args().Get(3), ctx.Int64("max-order-bytes"))
	if err != nil {
		return nil, ca.MTCBundle{}, fmt.Errorf("retrieve MTC order: %w", err)
	}
	if order.Status == acme.StatusProcessing {
		return nil, ca.MTCBundle{}, errors.New("MTC order is still processing; retry with the same account and order URL")
	}
	if order.Status != acme.StatusValid || order.CertificateURL == "" {
		return nil, ca.MTCBundle{}, fmt.Errorf("MTC order is not available: %s", order.Status)
	}
	bundle, err := client.FetchMTCBundleContext(operation, order.CertificateURL, bundleLimit)
	if err != nil {
		return nil, ca.MTCBundle{}, fmt.Errorf("retrieve MTC certificate: %w", err)
	}
	if bundle.Pending {
		return nil, ca.MTCBundle{}, errors.New("MTC certificate representation is still pending")
	}
	return client, bundle, nil
}

func readMTCAccountKey(path, passwordFile string, maxBytes int64) (*jose.JSONWebKey, error) {
	keyBytes, err := readBoundedMTCFile(path, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	}
	defer clear(keyBytes)
	keyOptions := []jose.Option{jose.WithFilename(path)}
	if passwordFile != "" {
		password, err := utils.ReadPasswordFromFile(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("read ACME account key password: %w", err)
		}
		defer clear(password[:cap(password)])
		keyOptions = append(keyOptions, jose.WithPassword(password))
	} else {
		var promptedPasswords [][]byte
		defer func() {
			for _, password := range promptedPasswords {
				clear(password[:cap(password)])
			}
		}()
		keyOptions = append(keyOptions, jose.WithPasswordPrompter(
			"Please enter the ACME account key password",
			func(prompt string) ([]byte, error) {
				password, err := ui.PromptPassword(prompt)
				if len(password) != 0 {
					promptedPasswords = append(promptedPasswords, password)
				}
				return password, err
			}))
	}
	plaintext, err := jose.Decrypt(keyBytes, keyOptions...)
	if err != nil {
		return nil, fmt.Errorf("invalid ACME account key: %w", err)
	}
	if len(plaintext) > 0 && (len(keyBytes) == 0 ||
		&plaintext[0] != &keyBytes[0]) {
		defer clear(plaintext[:cap(plaintext)])
	}
	accountKey, err := jose.ParseKey(plaintext, keyOptions...)
	if err != nil {
		return nil, fmt.Errorf("invalid ACME account key: %w", err)
	}
	return accountKey, nil
}

func writeVerifiedMTCBundle(encoded []byte, trust mtccert.Trust, path string) error {
	der, err := decodeMTCBundle(encoded, trust)
	if err != nil {
		return fmt.Errorf("invalid MTC certificate bundle: %w", err)
	}
	trust.Now = time.Now()
	if _, err := mtccert.VerifyStandalone(der, trust); err != nil {
		return fmt.Errorf("MTC certificate verification failed: %w", err)
	}
	return writeExclusiveMTCFile(path, encoded)
}

func writeExclusiveMTCFile(path string, contents []byte) error {
	output, err := os.OpenFile(path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create MTC certificate file: %w", err)
	}
	written, writeErr := output.Write(contents)
	closeErr := output.Close()
	if writeErr == nil && written != len(contents) {
		writeErr = io.ErrShortWrite
	}
	if writeErr != nil || closeErr != nil {
		cleanupErr := os.Remove(path)
		return errors.Join(writeErr, closeErr, cleanupErr)
	}
	return nil
}
