// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql/database"
	"github.com/urfave/cli"
)

func readRequiredGenerationCRL(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("--crl-file is required by the current generation")
	}
	return readBoundedMTCFile(path, limit)
}

func mtcGenerationIdentityFlags() []cli.Flag {
	return []cli.Flag{
		cli.StringFlag{Name: "instance-pin", Usage: "Canonical TrustInstancePin JSON for this new-format CA instance"},
		cli.StringFlag{Name: "instance-pin-sha256", Usage: "Independently approved SHA-256 of the instance pin file"},
		cli.DurationFlag{Name: "trust-lock-timeout", Value: 300 * time.Second, Usage: "Maximum wait for each trust-state file lock"},
	}
}

func mtcGenerationBootstrapFlags() []cli.Flag {
	return append(mtcGenerationIdentityFlags(),
		cli.BoolFlag{Name: "generation", Usage: "Explicitly initialize or replace a trust generation; new instances only, no migration"},
		cli.BoolFlag{Name: "preview", Usage: "Compare approved policy fields with existing local trust. No writes, proof validation or network access"},
		cli.StringFlag{Name: "generation-evidence", Usage: "Bounded canonical continuity and checkpoint evidence JSON for a new version; omit when completing or confirming the same version"},
		cli.StringFlag{Name: "validation-mode", Value: "local", Usage: "Independently approved validation mode: local or delegated"},
		cli.StringFlag{Name: "publication-certificate", Usage: "Public DER or single PEM TLS certificate of this update service; validate locally for publication instead of fetching"},
		cli.StringFlag{Name: "validation-origin", Usage: "Independently approved HTTPS origin of the delegated validation service"},
		cli.StringFlag{Name: "validation-role", Usage: "Independently approved delegated role: subtree-validation-authority"},
		cli.StringFlag{Name: "validation-spki-sha256", Usage: "Independently approved SHA-256 of the delegated service TLS SPKI"},
		cli.StringFlag{Name: "distribution-root", Usage: "PEM roots authenticating the delegated HTTPS service"},
		cli.StringFlag{Name: "distribution-client-cert", Usage: "PEM client certificate for the delegated service"},
		cli.StringFlag{Name: "distribution-client-key", Usage: "PEM client private key for the delegated service"},
		cli.DurationFlag{Name: "generation-timeout", Value: 300 * time.Second, Usage: "Maximum duration of the explicit generation application"},
	)
}

func decodeMTCDigest(value string) ([32]byte, error) {
	var result [32]byte
	data, err := hex.DecodeString(value)
	if err != nil || len(data) != len(result) {
		return result, errors.New("expected a 32-byte hexadecimal SHA-256 value")
	}
	copy(result[:], data)
	return result, nil
}

func validMTCGenerationLimit(limit int64) bool {
	return limit > 0 && limit <= database.MaxBoundedGetValueBytes-40
}

func readMTCGenerationPin(ctx *cli.Context, limit int64) (truststate.TrustInstancePin, error) {
	if !validMTCGenerationLimit(limit) || ctx.Duration("trust-lock-timeout") <= 0 {
		return truststate.TrustInstancePin{}, errors.New("invalid generation policy limit or file-lock timeout")
	}
	expected, err := decodeMTCDigest(ctx.String("instance-pin-sha256"))
	if err != nil {
		return truststate.TrustInstancePin{}, fmt.Errorf("instance pin digest: %w", err)
	}
	data, err := readBoundedMTCFile(ctx.String("instance-pin"), limit)
	if err != nil {
		return truststate.TrustInstancePin{}, err
	}
	if sha256.Sum256(data) != expected {
		return truststate.TrustInstancePin{}, errors.New("instance pin differs from its independently approved digest")
	}
	return truststate.DecodeTrustInstancePin(data, int(limit))
}

func rejectMTCGenerationOptions(ctx *cli.Context) error {
	return rejectMTCOptions(ctx, "requires --generation",
		"instance-pin", "instance-pin-sha256", "trust-lock-timeout", "preview", "generation-evidence", "validation-mode",
		"validation-origin", "validation-role", "validation-spki-sha256", "generation-timeout", "publication-certificate",
		"distribution-root", "distribution-client-cert", "distribution-client-key", "crl-file", "log-number")
}
