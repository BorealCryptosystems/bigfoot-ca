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
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil || selected == nil && group == nil {
		return nil, err
	}
	if kind != SignType {
		return nil, errors.New("issuer or population selection applies only to initial X.509 issuance")
	}
	if current.CertificateRequest != nil && current.ConfirmationFingerprint != "" {
		return nil, errors.New("issuer or population selection requires exactly one CSR confirmation")
	}
	var options []token.Options
	if selected != nil {
		options = append(options, token.WithClaim("issuerGeneration", *selected))
	}
	if group != nil {
		options = append(options, token.WithClaim("population", *group))
	}
	switch {
	case current.CertificateRequest != nil && len(current.CertificateRequest.Raw) > 0:
		options = append(options, token.WithFingerprint(current.CertificateRequest))
	case current.ConfirmationFingerprint != "":
		digest, err := base64.RawURLEncoding.Strict().DecodeString(current.ConfirmationFingerprint)
		if err != nil || len(digest) != sha256.Size || base64.RawURLEncoding.EncodeToString(digest) != current.ConfirmationFingerprint {
			return nil, errors.New("issuer or population selection requires a canonical SHA-256 CSR fingerprint")
		}
		options = append(options, token.WithConfirmationFingerprint(current.ConfirmationFingerprint))
	default:
		return nil, errors.New("issuer or population selection requires confirmation of the exact CSR")
	}
	if current.CustomAttributes != nil {
		options = append(options, token.WithUserData(current.CustomAttributes))
	}
	return options, nil
}
