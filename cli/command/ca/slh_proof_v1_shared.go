// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"encoding/json"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

// SLHProofV1Credentials selects an SLH X5C authentication certificate and
// matching signer for CLI operations that do not issue X.509 certificates.
// The returned signer may contain sensitive in-memory key material; the
// caller must keep its lifetime within the operation.
func SLHProofV1Credentials(ctx *cli.Context, maxBytes int64) (
	[][]byte, crypto.Signer, bool, error,
) {
	return slhProofV1SignAuth(ctx, maxBytes)
}

// SLHProofV1Body binds the exact application JSON to a one-use X.509 proof.
// The CA still applies operation-specific authorization after verification.
func SLHProofV1Body(ctx *cli.Context, chain [][]byte,
	signer crypto.Signer, maxBytes int64, operation, route string,
	request json.RawMessage,
) ([]byte, config.SLHProofPolicy, error) {
	return slhLifecycleV1Body(ctx, chain, signer, maxBytes,
		operation, route, request)
}

// SLHProofV1Client uses service TLS trust without a client certificate.
func SLHProofV1Client(ctx *cli.Context, caURL string) (*clientca.Client, error) {
	return slhLifecycleV1Client(ctx, caURL)
}

// SLHProofV1CAURL resolves a configured HTTPS CA origin.
func SLHProofV1CAURL(ctx *cli.Context) (string, error) {
	return compositeCAURL(ctx)
}

// SLHProofV1ServiceRoot selects the distinct TLS service trust root.
func SLHProofV1ServiceRoot(ctx *cli.Context) error {
	return selectSLHServiceRoot(ctx)
}

// SLHProofV1TemplateData bounds --set-file before decoding and also bounds
// the encoded map formed from --set flags. The caller owns the returned JSON.
func SLHProofV1TemplateData(ctx *cli.Context) (json.RawMessage, error) {
	policy, err := slhProofV1Policy(ctx)
	if err != nil {
		return nil, err
	}
	data, err := flags.GetTemplateDataWithReader(ctx, func(path string) ([]byte, error) {
		return slhReadLimited(path, policy.ApplicationBytes)
	})
	if err != nil || len(data) == 0 {
		return nil, err
	}
	encoded, err := json.Marshal(data)
	if err != nil || int64(len(encoded)) > policy.ApplicationBytes {
		return nil, errors.New("SLH proof template data exceeds its limit")
	}
	return encoded, nil
}
