// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// RevokeACMEWithSavedAccount uses a previously authenticated account URL and
// key. Retired issuers deliberately do not expose the account endpoint.
// The server authenticates and authorizes the signed revocation itself.
// This does not select an account for any other operation.
func RevokeACMEWithSavedAccount(ctx context.Context, endpoint, accountURL string,
	key *jose.JSONWebKey, cert *x509.Certificate, reason *int, opts ...ClientOption) error {
	client, err := newACMEClientWithKeyModeContext(ctx, endpoint, key, true, opts...)
	if err != nil {
		return err
	}
	if client.validateAccountURL(accountURL) != nil {
		return errors.New("invalid ACME account URL for revocation")
	}
	client.kid = accountURL
	return client.RevokeCertificateWithAccountKeyContext(ctx, cert, reason)
}
