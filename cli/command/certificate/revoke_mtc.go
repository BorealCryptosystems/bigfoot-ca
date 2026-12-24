// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func revokeMTCCommand() cli.Command {
	return cli.Command{
		Name:      "revoke-mtc",
		Usage:     "revoke a verified standalone or landmark-relative MTC through its ACME account",
		UsageText: "bigfoot certificate revoke-mtc <directory-url> <account-url> <account-key-file> <certificate-file> --root <tls-root> --trust-policy <file> [--representation standalone|landmark-relative]",
		Description: `The certificate and its Merkle proof are verified against an
independent trust policy before a signed ACME revocation is sent. The account
must be authorized by the issuer to revoke this certificate. For a relative
proof, select landmark-relative and supply the pinned reader state and
distribution settings used by retrieve-mtc. The ACME service and the private
distribution have distinct client identities. A successful revocation does
not confirm that a new CRL has been published.`,
		Action: revokeMTCAction,
		Flags: append(mtcDistributionFlags(), []cli.Flag{
			cli.StringFlag{Name: "password-file", Usage: "Password file for an encrypted account key"},
			cli.IntFlag{Name: "reason", Value: -1, Usage: "RFC 5280 revocation reason code; default uses the server policy"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file size in bytes"},
			cli.Int64Flag{Name: "max-account-key-bytes", Value: mtcDefaultAccountKeyMaxBytes, Usage: "Maximum encoded account key file size in bytes"},
			cli.Int64Flag{Name: "max-input-bytes", Usage: "Maximum encoded certificate file size in bytes; zero derives a bound from the trust policy"},
		}...),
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
	operation, cancel := cautils.CommandContext()
	defer cancel()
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
	if err := validateMTCDistributionOptions(ctx); err != nil {
		return err
	}
	der, err := verifiedMTCRevocationInput(operation, ctx, policyBytes, int(policyLimit))
	if err != nil {
		return fmt.Errorf("MTC certificate verification failed: %w", err)
	}
	accountKey, err := readMTCAccountKey(ctx.Args().Get(2),
		ctx.String("password-file"), keyLimit)
	if err != nil {
		return err
	}
	options, err := cautils.TransportOptions(ctx, ctx.Args().First(), ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	client, err := ca.OpenACMEClientWithAccountKeyContext(operation, ctx.Args().First(),
		ctx.Args().Get(1), accountKey, options...)
	if err != nil {
		return fmt.Errorf("open ACME account: %w", err)
	}
	var reason *int
	if reasonCode >= 0 {
		reason = &reasonCode
	}
	if err := client.RevokeMTCCertificateContext(operation, der, reason); err != nil {
		return &mtcRevocationError{cause: err}
	}
	return nil
}

// Only local messages reach the terminal. Callers can inspect the original
// ACME problem and cancellation cause without echoing remote details.
type mtcRevocationError struct {
	cause error
}

func (e *mtcRevocationError) Unwrap() error { return e.cause }

func (e *mtcRevocationError) Error() string {
	var uncertain *ca.ACMEMutationOutcomeUncertainError
	var problem *acme.Error
	switch {
	case errors.Is(e.cause, authority.ErrMTCRevocationPersisted):
		return authority.ErrMTCRevocationPersisted.Error()
	case errors.As(e.cause, &uncertain):
		return "MTC revocation outcome unknown; reconcile before any further action"
	case errors.As(e.cause, &problem):
		switch problem.Type {
		case "urn:ietf:params:acme:error:alreadyRevoked":
			return "MTC certificate already revoked"
		case "urn:ietf:params:acme:error:unauthorized":
			return "ACME account not authorized to revoke this MTC certificate"
		}
		return "ACME server refused MTC revocation"
	default:
		return "MTC revocation request failed"
	}
}

func validateMTCDistributionOptions(ctx *cli.Context) error {
	relative := ctx.String("representation") == "landmark-relative"
	if !relative && ctx.String("representation") != "standalone" &&
		(ctx.IsSet("representation") || ctx.String("representation") != "") {
		return errors.New("invalid MTC certificate representation")
	}
	if ctx.Bool("public") || !relative {
		for _, option := range []string{"distribution-url", "distribution-root", "distribution-client-cert", "distribution-client-key"} {
			if ctx.IsSet(option) {
				return errors.New("private distribution options require a private landmark-relative proof")
			}
		}
	}
	return nil
}

func verifiedMTCRevocationInput(operation context.Context, ctx *cli.Context,
	policy []byte, policyLimit int,
) (der []byte, result error) {
	relative := ctx.String("representation") == "landmark-relative"
	var trust mtccert.Trust
	var err error
	if ctx.Bool("public") {
		_, trust, err = transport.DecodePublicTrustPolicyV2(policy, time.Now().UTC(), policyLimit)
	} else {
		trust, err = transport.DecodeTrustPolicy(policy, time.Now().UTC(), policyLimit)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	var reader *relativeMTCReader
	if relative && !ctx.Bool("public") {
		reader, err = openRelativeMTCReader(ctx, trust, policyLimit)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, reader.close()) }()
		trust = reader.trust
	}
	encoded, der, err := readMTCProof(ctx.Args().Get(3), ctx.Int64("max-input-bytes"), trust, relative)
	if err != nil {
		return nil, err
	}
	var subtree transport.VerifiedSubtree
	var index uint64
	if relative {
		index, err = mtcRelativeIndex(der, trust)
		if err != nil {
			return nil, err
		}
	}
	switch {
	case ctx.Bool("public"):
		state, public, err := openPublicMTCReader(ctx, policy, trust)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		request, cancel := context.WithTimeout(operation, public.Timeout)
		defer cancel()
		if !relative {
			current, err := public.OpenTrust(request)
			if err != nil {
				return nil, err
			}
			_, err = current.VerifyStandalone(der)
			return der, err
		}
		subtree, err = public.FetchTrustedSubtree(request, index)
		if err != nil {
			return nil, err
		}
	case relative:
		request, cancel := context.WithTimeout(operation, reader.timeout)
		defer cancel()
		subtree, err = reader.client.FetchTrustedSubtree(request, index)
		if err != nil {
			return nil, err
		}
	default:
		trust.Now = time.Now().UTC()
		_, err = mtccert.VerifyStandalone(der, trust)
		return der, err
	}
	if _, err := subtree.Verify(der); err != nil {
		return nil, err
	}
	if err := verifyRelativeMTCProperties(encoded, subtree); err != nil {
		return nil, err
	}
	return der, nil
}

func mtcRelativeIndex(der []byte, trust mtccert.Trust) (uint64, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 ||
		leaf.SerialNumber.BitLen() > 64 || uint16(leaf.SerialNumber.Uint64()>>48) != trust.LogNumber {
		return 0, errors.New("invalid landmark-relative MTC log or serial")
	}
	index := leaf.SerialNumber.Uint64() & (1<<48 - 1)
	if index >= merkle.MaxTreeSize {
		return 0, errors.New("invalid landmark-relative MTC index")
	}
	return index, nil
}
