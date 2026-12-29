// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

const mtcDefaultPolicyMaxBytes int64 = 256 << 10

func verifyMTCCommand() cli.Command {
	return cli.Command{
		Name:      "verify-mtc",
		Usage:     "verify a standalone or landmark-relative MTC locally, without network access",
		UsageText: "bigfoot certificate verify-mtc <certificate-file> --trust-policy <file> [--representation standalone|landmark-relative] [--max-policy-bytes <bytes>] [--max-input-bytes <bytes>]",
		Action:    verifyMTCAction,
		Flags: append([]cli.Flag{
			cli.StringFlag{Name: "representation", Value: "standalone", Usage: "standalone or landmark-relative; the latter requires local subtrees pinned with bootstrap-mtc-trust --local-landmarks"},
			cli.StringFlag{Name: "trust-state-config", Usage: "Pinned local landmark policy state"},
			cli.StringFlag{Name: "trust-state-anchor", Usage: "Independent local rollback-control state"},
			cli.StringFlag{Name: "trust-policy", Usage: "Versioned MTC trust policy JSON, including CA and mirror identities, keys and revocation policy"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file size in bytes"},
			cli.Int64Flag{Name: "max-input-bytes", Usage: "Maximum encoded certificate file size in bytes; zero derives a bound from the trust policy"},
		}, mtcGenerationVerifyFlags()...),
	}
}

func verifyMTCAction(ctx *cli.Context) error {
	if ctx.NArg() != 1 || ctx.String("trust-policy") == "" {
		return errors.New("verify-mtc requires a certificate file and --trust-policy")
	}
	if !ctx.Bool("generation") {
		if err := rejectMTCGenerationOptions(ctx); err != nil {
			return err
		}
		if err := validateMTCDistributionOptions(ctx); err != nil {
			return err
		}
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	if policyLimit <= 0 || policyLimit >= math.MaxInt {
		return errors.New("invalid MTC trust policy limit")
	}
	if ctx.Bool("generation") && !validMTCGenerationLimit(policyLimit) {
		return errors.New("generation policy exceeds the supported storage bound")
	}
	policyBytes, err := readBoundedMTCFile(ctx.String("trust-policy"), policyLimit)
	if err != nil {
		return fmt.Errorf("read MTC trust policy: %w", err)
	}
	if ctx.Bool("generation") {
		return verifyMTCGeneration(ctx, policyBytes, int(policyLimit))
	}
	if ctx.String("representation") == "landmark-relative" {
		return verifyOfflineRelativeMTC(ctx, policyBytes, int(policyLimit))
	}
	trust, err := transport.DecodeTrustPolicy(policyBytes, time.Now(), int(policyLimit))
	if err != nil {
		return fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	_, der, err := readMTCProof(ctx.Args().First(), ctx.Int64("max-input-bytes"), trust, false)
	if err != nil {
		return err
	}
	if _, err := mtccert.VerifyStandalone(der, trust); err != nil {
		return fmt.Errorf("MTC certificate verification failed: %w", err)
	}
	return nil
}

// Offline verification never fetches a checkpoint. The policy publisher
// authenticates the subtree hashes before the operator pins the policy.
func verifyOfflineRelativeMTC(ctx *cli.Context, policy []byte, limit int) (result error) {
	document, trust, err := transport.DecodeGenericTrustPolicyV1(policy, time.Now().UTC(), limit)
	if err != nil || document.Distribution != "policy" {
		return errors.New("offline MTC verification requires an authenticated local landmark policy")
	}
	identity, err := mtccert.GenericTrustStateIdentity(trust)
	if err != nil {
		return err
	}
	configPath, anchorPath := ctx.String("trust-state-config"), ctx.String("trust-state-anchor")
	for _, path := range []string{configPath, anchorPath} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return errors.New("offline MTC verification requires two existing trust-state files")
		}
	}
	state, err := truststate.Open(configPath, anchorPath, identity, limit)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	verified, err := transport.OpenGenericTrust(state, limit)
	if err != nil {
		return err
	}
	snapshot, err := state.Snapshot()
	if err != nil || !bytes.Equal(snapshot.Payload, policy) {
		return errors.New("local landmark policy does not match the pinned state")
	}
	encoded, der, err := readMTCProof(ctx.Args().First(), ctx.Int64("max-input-bytes"), trust.Certificate, true)
	if err != nil {
		return err
	}
	_, landmark, err := verified.VerifyRelative(der)
	if err != nil {
		return fmt.Errorf("invalid offline landmark-relative MTC: %w", err)
	}
	if encoded[0] != 0x30 {
		block, _ := pem.Decode(encoded)
		if block != nil && block.Type == "CERTIFICATE PROPERTIES" {
			expected, err := transport.LandmarkPropertiesPEM(document.CAID, document.LogNumber, landmark.Number)
			if err != nil || !bytes.Equal(pem.EncodeToMemory(block), expected) {
				return errors.New("MTC properties do not match the trusted landmark")
			}
		}
	}
	return nil
}

func readMTCProof(path string, inputLimit int64, trust mtccert.Trust, relative bool) ([]byte, []byte, error) {
	var err error
	if inputLimit == 0 {
		inputLimit, err = defaultMTCInputLimit(trust)
		if err != nil {
			return nil, nil, err
		}
	}
	if inputLimit <= 0 || inputLimit >= math.MaxInt {
		return nil, nil, errors.New("invalid MTC certificate input limit")
	}
	encoded, err := readBoundedMTCFile(path, inputLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("read MTC certificate: %w", err)
	}
	der, err := decodeMTCBundleForRepresentation(encoded, trust, relative)
	if err != nil {
		return nil, nil, err
	}
	return encoded, der, nil
}

// DER and leaf-only PEM carry no CertificatePropertyList. When supplied,
// check the entire list against the authenticated landmark, not only the CA prefix.
func verifyRelativeMTCProperties(encoded []byte, subtree transport.VerifiedSubtree) error {
	if len(encoded) == 0 || encoded[0] == 0x30 {
		return nil
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE PROPERTIES" {
		return nil
	}
	anchor, groups, err := transport.DecodeCertificateProperties(block.Bytes)
	if err != nil {
		return err
	}
	return subtree.VerifyProperties(anchor, groups)
}

func readBoundedMTCFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" || maxBytes <= 0 || maxBytes >= math.MaxInt {
		return nil, errors.New("invalid MTC file limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("MTC file exceeds configured limit")
	}
	return data, nil
}

func defaultMTCInputLimit(trust mtccert.Trust) (int64, error) {
	derLimit := int64(trust.Limits.MaxCertificateBytes)
	chainLimit := int64(trust.MaxChainBytes)
	count := int64(trust.MaxChainCertificates) + 1
	if derLimit <= 0 || chainLimit < 0 || count <= 0 ||
		count > (math.MaxInt64-2*65537)/128 ||
		derLimit > math.MaxInt64/2 ||
		chainLimit > math.MaxInt64/2-derLimit {
		return 0, errors.New("invalid MTC input limit in trust policy")
	}
	totalDER := derLimit + chainLimit
	if totalDER > (math.MaxInt64-2*65537-128*count)/2 {
		return 0, errors.New("invalid MTC input limit in trust policy")
	}
	// PEM base64 plus line breaks and block labels fit below two bytes per DER
	// byte, plus the maximum property list and labels for each chain element.
	return 2*totalDER + 128*count + 2*65537, nil
}

func decodeMTCBundle(input []byte, trust mtccert.Trust) ([]byte, error) {
	return decodeMTCBundleForRepresentation(input, trust, false)
}

func decodeMTCRelativeBundle(input []byte, trust mtccert.Trust) ([]byte, error) {
	return decodeMTCBundleForRepresentation(input, trust, true)
}

func decodeMTCBundleForRepresentation(input []byte, trust mtccert.Trust,
	relative bool,
) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("empty MTC certificate")
	}
	if input[0] == 0x30 {
		if len(input) > trust.Limits.MaxCertificateBytes {
			return nil, errors.New("MTC DER exceeds trust policy limit")
		}
		return input, nil
	}
	var der []byte
	chainIndex := 0
	propertiesSeen := false
	for len(bytes.TrimSpace(input)) != 0 {
		if !bytes.HasPrefix(bytes.TrimSpace(input), []byte("-----BEGIN ")) {
			return nil, errors.New("unexpected text in MTC PEM bundle")
		}
		block, rest := pem.Decode(input)
		// pem.Decode skips malformed blocks in search of a subsequent
		// valid one. A damaged proof description must not disappear this way.
		if block == nil || len(block.Headers) != 0 ||
			bytes.Count(input[:len(input)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("invalid MTC PEM bundle")
		}
		input = rest
		switch block.Type {
		case "CERTIFICATE PROPERTIES":
			if propertiesSeen || der != nil {
				return nil, errors.New("MTC properties must be first")
			}
			anchorID, _, err := transport.DecodeCertificateProperties(block.Bytes)
			if err != nil || !relative && !bytes.Equal(anchorID, trust.CAID) ||
				relative && (len(anchorID) <= len(trust.CAID) ||
					!bytes.HasPrefix(anchorID, trust.CAID)) {
				return nil, errors.New("MTC properties do not match trust anchor")
			}
			propertiesSeen = true
		case "CERTIFICATE":
			if der == nil {
				if len(block.Bytes) == 0 || len(block.Bytes) > trust.Limits.MaxCertificateBytes {
					return nil, errors.New("MTC certificate exceeds trust policy limit")
				}
				der = block.Bytes
				continue
			}
			var expected []byte
			if chainIndex == 0 {
				expected = trust.CACertificateDER
			} else if chainIndex-1 < len(trust.IntermediateDER) {
				expected = trust.IntermediateDER[chainIndex-1]
			}
			if len(expected) == 0 || !bytes.Equal(block.Bytes, expected) {
				return nil, errors.New("MTC chain differs from trust policy")
			}
			chainIndex++
		default:
			return nil, errors.New("unexpected MTC PEM block")
		}
	}
	if der == nil || trust.Mode == mtccert.TrustPKIX &&
		chainIndex != 1+len(trust.IntermediateDER) {
		return nil, errors.New("MTC certificate bundle is incomplete")
	}
	return der, nil
}
