// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

func bootstrapMTCTrustCommand() cli.Command {
	return cli.Command{
		Name:      "bootstrap-mtc-trust",
		Usage:     "initialize separate MTC trust and rollback-control files",
		UsageText: "bigfoot certificate bootstrap-mtc-trust <policy-file> <config-state-file> <anchor-state-file> --policy-version <number> --policy-sha256 <digest>",
		Description: `Use a policy version and SHA-256 digest obtained from an independent
trusted source. The two state files must be kept in separate restoration
domains. Historical modes cannot replace existing state. With --generation,
only new-format instances are supported: a separately approved replacement or
completion of already anchored metadata is explicit. No migration occurs.`,
		Action: bootstrapMTCTrustAction,
		Flags: append([]cli.Flag{
			cli.BoolFlag{Name: "local-landmarks", Usage: "Pin an independently authenticated generic v1 policy containing trusted landmark subtrees for offline verification"},
			cli.BoolFlag{Name: "public", Usage: "Bootstrap a version-2 public MTC trust policy without an embedded CRL"},
			cli.StringFlag{Name: "policy-version", Usage: "Positive version from the trust authority"},
			cli.StringFlag{Name: "policy-sha256", Usage: "Hex SHA-256 of the exact policy file from an independent trusted source"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum policy file size in bytes"},
		}, mtcGenerationBootstrapFlags()...),
	}
}

func bootstrapMTCTrustAction(ctx *cli.Context) (result error) {
	if ctx.NArg() != 3 || ctx.String("policy-version") == "" ||
		ctx.String("policy-sha256") == "" {
		return errors.New("bootstrap-mtc-trust requires three paths, a version and a SHA-256 digest")
	}
	if ctx.Bool("local-landmarks") && ctx.Bool("public") {
		return errors.New("a local landmark policy cannot be a public distribution policy")
	}
	if !ctx.Bool("generation") {
		if err := rejectMTCGenerationOptions(ctx); err != nil {
			return err
		}
	}
	limit := ctx.Int64("max-policy-bytes")
	if limit <= 0 || limit >= math.MaxInt {
		return errors.New("invalid MTC trust policy limit")
	}
	if ctx.Bool("generation") && !validMTCGenerationLimit(limit) {
		return errors.New("generation policy exceeds the supported storage bound")
	}
	version, err := strconv.ParseUint(ctx.String("policy-version"), 10, 64)
	if err != nil || version == 0 {
		return errors.New("invalid MTC trust policy version")
	}
	digestBytes, err := hex.DecodeString(ctx.String("policy-sha256"))
	if err != nil || len(digestBytes) != sha256.Size {
		return errors.New("invalid MTC trust policy digest")
	}
	var expected [sha256.Size]byte
	copy(expected[:], digestBytes)
	policy, err := readBoundedMTCFile(ctx.Args().Get(0), limit)
	if err != nil {
		return fmt.Errorf("read MTC trust policy: %w", err)
	}
	if sha256.Sum256(policy) != expected {
		return errors.New("MTC trust policy digest does not match the independent value")
	}
	if ctx.Bool("generation") {
		return bootstrapMTCGeneration(ctx, policy, version, expected, int(limit))
	}
	if ctx.Bool("local-landmarks") {
		document, trust, err := transport.DecodeGenericTrustPolicyV1(policy, time.Now().UTC(), int(limit))
		if err != nil || document.Distribution != "policy" || document.PolicyVersion != version {
			return errors.New("invalid local MTC landmark policy or version")
		}
		identity, err := mtccert.GenericTrustStateIdentity(trust)
		if err != nil {
			return err
		}
		validate := transport.ValidateGenericTrustPolicyForIdentity(identity, version, int(limit))
		return bootstrapMTCPinnedState(ctx, identity, int(limit), version, expected, policy, validate)
	}
	var trust mtccert.Trust
	var validate truststate.Validator
	if ctx.Bool("public") {
		var publicPolicy transport.PublicTrustPolicyV2
		publicPolicy, trust, err = transport.DecodePublicTrustPolicyV2(
			policy, time.Now().UTC(), int(limit))
		if err != nil || publicPolicy.PolicyVersion != version {
			return errors.New("public MTC policy or out-of-band version is invalid")
		}
	} else {
		trust, err = transport.DecodeTrustPolicy(policy, time.Now().UTC(), int(limit))
		if err != nil {
			return fmt.Errorf("invalid private MTC trust policy: %w", err)
		}
	}
	identity, err := mtccert.TrustStateIdentity(trust)
	if err != nil {
		return fmt.Errorf("invalid MTC trust identity: %w", err)
	}
	if ctx.Bool("public") {
		validate = transport.ValidatePublicTrustPolicyForIdentity(
			identity, version, int(limit))
	} else {
		validate = transport.ValidateTrustPolicyForIdentity(identity,
			int(limit))
	}
	return bootstrapMTCPinnedState(ctx, identity, int(limit), version, expected, policy, validate)
}

func bootstrapMTCPinnedState(ctx *cli.Context, identity string, limit int, version uint64,
	expected [sha256.Size]byte, policy []byte, validate truststate.Validator,
) (result error) {
	state, err := truststate.Open(ctx.Args().Get(1), ctx.Args().Get(2),
		identity, limit)
	if err != nil {
		return fmt.Errorf("open MTC trust state: %w", err)
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	if err := state.Bootstrap(version, expected, policy,
		validate); err != nil {
		return fmt.Errorf("bootstrap MTC trust: %w", err)
	}
	return nil
}
