// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func revokeMTCCommand() cli.Command {
	return cli.Command{
		Name:      "revoke-mtc",
		Usage:     "revoke a verified standalone MTC through its ACME account",
		UsageText: "bigfoot certificate revoke-mtc <directory-url> <account-url> <account-key-file> <certificate-file> --root <tls-root> --trust-policy <file>",
		Description: `The certificate and its Merkle proof are verified against an
independent trust policy before a signed ACME revocation is sent. The account
must be authorized by the issuer to revoke this certificate.`,
		Action: revokeMTCAction,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "root", Usage: "PEM root for the ACME service TLS connection"},
			cli.StringFlag{Name: "trust-policy", Usage: "Independent versioned MTC trust policy JSON"},
			cli.StringFlag{Name: "password-file", Usage: "Password file for an encrypted account key"},
			cli.IntFlag{Name: "reason", Value: -1, Usage: "RFC 5280 revocation reason code; default uses the server policy"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file size in bytes"},
			cli.Int64Flag{Name: "max-account-key-bytes", Value: mtcDefaultAccountKeyMaxBytes, Usage: "Maximum encoded account key file size in bytes"},
			cli.Int64Flag{Name: "max-input-bytes", Usage: "Maximum encoded certificate file size in bytes; zero derives a bound from the trust policy"},
		},
	}
}

func revokeMTCAction(ctx *cli.Context) error {
	if ctx.NArg() != 4 || ctx.String("root") == "" ||
		ctx.String("trust-policy") == "" {
		return errors.New("revoke-mtc requires four arguments, --root and --trust-policy")
	}
	if !mtccert.StandaloneAvailable() {
		return mtccert.ErrToolchainUnavailable
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	keyLimit := ctx.Int64("max-account-key-bytes")
	if policyLimit <= 0 || policyLimit >= math.MaxInt ||
		keyLimit <= 0 || keyLimit >= math.MaxInt {
		return errors.New("invalid MTC input size limit")
	}
	reasonCode := ctx.Int("reason")
	if reasonCode < -1 || reasonCode > 10 || reasonCode == 7 {
		return errors.New("invalid MTC revocation reason")
	}
	policyBytes, err := readBoundedMTCFile(ctx.String("trust-policy"), policyLimit)
	if err != nil {
		return fmt.Errorf("read MTC trust policy: %w", err)
	}
	trust, err := transport.DecodeTrustPolicy(policyBytes, time.Now(), int(policyLimit))
	if err != nil {
		return fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	inputLimit := ctx.Int64("max-input-bytes")
	if inputLimit == 0 {
		inputLimit, err = defaultMTCInputLimit(trust)
		if err != nil {
			return err
		}
	}
	if inputLimit <= 0 || inputLimit >= math.MaxInt {
		return errors.New("invalid MTC certificate input limit")
	}
	encoded, err := readBoundedMTCFile(ctx.Args().Get(3), inputLimit)
	if err != nil {
		return fmt.Errorf("read MTC certificate: %w", err)
	}
	der, err := decodeMTCBundle(encoded, trust)
	if err != nil {
		return fmt.Errorf("invalid MTC certificate bundle: %w", err)
	}
	trust.Now = time.Now()
	if _, err := mtccert.VerifyStandalone(der, trust); err != nil {
		return fmt.Errorf("MTC certificate verification failed: %w", err)
	}
	accountKey, err := readMTCAccountKey(ctx.Args().Get(2),
		ctx.String("password-file"), keyLimit)
	if err != nil {
		return err
	}
	client, err := ca.OpenACMEClientWithAccountKey(ctx.Args().Get(0),
		ctx.Args().Get(1), accountKey, ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return fmt.Errorf("open ACME account: %w", err)
	}
	var reason *int
	if reasonCode >= 0 {
		reason = &reasonCode
	}
	if err := client.RevokeMTCCertificate(der, reason); err != nil {
		return fmt.Errorf("revoke MTC certificate: %w", err)
	}
	return nil
}
