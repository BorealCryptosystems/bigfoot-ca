// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type mtcIssueLifecycle struct {
	operation     string
	previousDER   []byte
	oldSigner     crypto.Signer
	caID          []byte
	relative      *relativeMTCReader
	proofLifetime time.Duration
}

func readMTCIssueLifecycle(ctx *cli.Context,
	csr *x509.CertificateRequest,
) (lifecycle *mtcIssueLifecycle, result error) {
	operation := ctx.String("lifecycle-operation")
	if operation == "" {
		if ctx.String("previous-certificate") != "" ||
			ctx.String("previous-key") != "" ||
			ctx.String("trust-policy") != "" ||
			ctx.IsSet("proof-lifetime") {
			return nil, errors.New("MTC lifecycle inputs require --lifecycle-operation")
		}
		return nil, nil
	}
	proofLifetime := ctx.Duration("proof-lifetime")
	if proofLifetime == 0 && !ctx.IsSet("proof-lifetime") {
		proofLifetime = 120 * time.Second
	}
	if (operation != "renew" && operation != "rekey") ||
		ctx.String("previous-certificate") == "" ||
		ctx.String("previous-key") == "" ||
		ctx.String("trust-policy") == "" || csr == nil ||
		proofLifetime < time.Second ||
		proofLifetime%time.Second != 0 ||
		ctx.Int64("max-proof-bytes") <= 0 ||
		ctx.Int64("max-proof-header-bytes") <= 0 ||
		ctx.Int64("max-proof-header-bytes") > ctx.Int64("max-proof-bytes") {
		return nil, errors.New("MTC lifecycle requires an operation, previous certificate, key and trust policy")
	}
	policyLimit := ctx.Int64("max-policy-bytes")
	keyLimit := ctx.Int64("max-previous-key-bytes")
	if policyLimit <= 0 || policyLimit >= math.MaxInt ||
		keyLimit <= 0 || keyLimit >= math.MaxInt {
		return nil, errors.New("invalid MTC lifecycle file limit")
	}
	policyBytes, err := readBoundedMTCFile(ctx.String("trust-policy"), policyLimit)
	if err != nil {
		return nil, fmt.Errorf("read MTC lifecycle trust policy: %w", err)
	}
	trust, err := transport.DecodeTrustPolicy(policyBytes,
		time.Now().UTC(), int(policyLimit))
	if err != nil {
		return nil, fmt.Errorf("invalid MTC lifecycle trust policy: %w", err)
	}
	inputLimit := ctx.Int64("max-previous-certificate-bytes")
	if inputLimit == 0 {
		inputLimit, err = defaultMTCInputLimit(trust)
		if err != nil {
			return nil, err
		}
	}
	if inputLimit <= 0 || inputLimit >= math.MaxInt {
		return nil, errors.New("invalid MTC previous certificate limit")
	}
	encoded, err := readBoundedMTCFile(ctx.String("previous-certificate"),
		inputLimit)
	if err != nil {
		return nil, fmt.Errorf("read previous MTC certificate: %w", err)
	}
	var previousDER []byte
	var relative *relativeMTCReader
	defer func() {
		if result != nil && relative != nil {
			result = errors.Join(result, relative.close())
		}
	}()
	switch ctx.String("representation") {
	case "standalone":
		previousDER, err = decodeMTCBundle(encoded, trust)
		if err == nil {
			_, err = mtccert.VerifyStandaloneForLifecycle(previousDER, trust)
		}
	case "landmark-relative":
		previousDER, err = decodeMTCRelativeBundle(encoded, trust)
		if err == nil {
			relative, err = openRelativeMTCReader(ctx, trust,
				int(policyLimit))
		}
		if err == nil {
			var parsed *x509.Certificate
			parsed, err = x509.ParseCertificate(previousDER)
			if err == nil && (parsed.SerialNumber == nil ||
				parsed.SerialNumber.Sign() < 0 ||
				parsed.SerialNumber.BitLen() > 64 ||
				uint16(parsed.SerialNumber.Uint64()>>48) != trust.LogNumber) {
				err = errors.New("invalid previous MTC log index")
			}
			if err == nil {
				requestContext, cancel := context.WithTimeout(
					context.Background(), relative.timeout)
				defer cancel()
				var subtree transport.VerifiedSubtree
				subtree, err = relative.client.FetchTrustedSubtree(
					requestContext, parsed.SerialNumber.Uint64()&(1<<48-1))
				if err == nil {
					_, err = subtree.VerifyForLifecycle(previousDER)
				}
			}
		}
	default:
		err = errors.New("invalid previous MTC representation")
	}
	if err != nil {
		return nil, fmt.Errorf("previous MTC certificate is not trusted: %w", err)
	}
	keyBytes, err := readBoundedMTCFile(ctx.String("previous-key"), keyLimit)
	if err != nil {
		return nil, fmt.Errorf("read previous MTC key: %w", err)
	}
	defer clear(keyBytes[:cap(keyBytes)])
	options := []pemutil.Options{pemutil.WithFilename(ctx.String("previous-key"))}
	if passwordPath := ctx.String("previous-key-password-file"); passwordPath != "" {
		password, passwordErr := slhOfflinePassword(passwordPath, keyLimit)
		if passwordErr != nil {
			return nil, passwordErr
		}
		defer clear(password[:cap(password)])
		options = append(options, pemutil.WithPassword(password))
	}
	key, err := pemutil.Parse(keyBytes, options...)
	signer, ok := key.(crypto.Signer)
	if err != nil || !ok {
		return nil, errors.New("previous MTC key is not a usable signer")
	}
	previous, err := x509.ParseCertificate(previousDER)
	if err != nil {
		return nil, errors.New("previous MTC certificate cannot be parsed")
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(spki, previous.RawSubjectPublicKeyInfo) {
		return nil, errors.New("previous MTC key does not match certificate")
	}
	sameKey := bytes.Equal(csr.RawSubjectPublicKeyInfo,
		previous.RawSubjectPublicKeyInfo)
	if operation == "renew" && !sameKey ||
		operation == "rekey" && sameKey {
		return nil, errors.New("MTC lifecycle CSR key does not match operation")
	}
	return &mtcIssueLifecycle{
		operation: operation, previousDER: previousDER,
		oldSigner: signer, caID: append([]byte(nil), trust.CAID...),
		relative: relative, proofLifetime: proofLifetime,
	}, nil
}
