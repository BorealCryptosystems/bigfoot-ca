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
)

const mtcDefaultPolicyMaxBytes int64 = 256 << 10

func verifyMTCCommand() cli.Command {
	return cli.Command{
		Name:      "verify-mtc",
		Usage:     "verify a standalone Merkle Tree Certificate against an independent trust policy",
		UsageText: "bigfoot certificate verify-mtc <certificate-file> --trust-policy <file> [--max-policy-bytes <bytes>] [--max-input-bytes <bytes>]",
		Action:    verifyMTCAction,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "trust-policy", Usage: "Versioned MTC trust policy JSON, including CA and mirror identities, keys and revocation policy"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file size in bytes"},
			cli.Int64Flag{Name: "max-input-bytes", Usage: "Maximum encoded certificate file size in bytes; zero derives a bound from the trust policy"},
		},
	}
}

func verifyMTCAction(ctx *cli.Context) error {
	if ctx.NArg() != 1 || ctx.String("trust-policy") == "" {
		return errors.New("verify-mtc requires a certificate file and --trust-policy")
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	if policyLimit <= 0 || policyLimit >= math.MaxInt {
		return errors.New("invalid MTC trust policy limit")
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
	encoded, err := readBoundedMTCFile(ctx.Args().Get(0), inputLimit)
	if err != nil {
		return fmt.Errorf("read MTC certificate: %w", err)
	}
	der, err := decodeMTCBundle(encoded, trust)
	if err != nil {
		return err
	}
	if _, err := mtccert.VerifyStandalone(der, trust); err != nil {
		return fmt.Errorf("MTC certificate verification failed: %w", err)
	}
	return nil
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
		if block == nil || len(block.Headers) != 0 {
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
