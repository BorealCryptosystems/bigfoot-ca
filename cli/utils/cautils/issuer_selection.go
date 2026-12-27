// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
)

// The confirmation comes from this call's inputs, never from the legacy
// shared context. Selecting a generation without its CSR binding is refused
// before reading a provisioner key or contacting the authority.
func selectedTokenOptions(ctx *cli.Context, kind int, current flowContext) ([]token.Options, error) {
	selected, err := flags.ParseIssuerGeneration(ctx)
	if err != nil || selected == nil {
		return nil, err
	}
	if kind != SignType {
		return nil, errors.New("issuer generation selection applies only to initial X.509 issuance")
	}
	if current.CertificateRequest != nil && current.ConfirmationFingerprint != "" {
		return nil, errors.New("issuer generation selection requires exactly one CSR confirmation")
	}
	options := []token.Options{token.WithClaim("issuerGeneration", *selected)}
	switch {
	case current.CertificateRequest != nil && len(current.CertificateRequest.Raw) > 0:
		options = append(options, token.WithFingerprint(current.CertificateRequest))
	case current.ConfirmationFingerprint != "":
		digest, err := base64.RawURLEncoding.Strict().DecodeString(current.ConfirmationFingerprint)
		if err != nil || len(digest) != sha256.Size {
			return nil, errors.New("issuer generation selection requires a canonical SHA-256 CSR fingerprint")
		}
		options = append(options, token.WithConfirmationFingerprint(current.ConfirmationFingerprint))
	default:
		return nil, errors.New("issuer generation selection requires confirmation of the exact CSR")
	}
	if current.CustomAttributes != nil {
		options = append(options, token.WithUserData(current.CustomAttributes))
	}
	return options, nil
}
