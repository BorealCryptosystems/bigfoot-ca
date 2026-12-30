// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package acmerevoke transfers verified revokeCert evidence between the ACME
// handler and the issuer guard. It has no wire representation.
package acmerevoke

import (
	"context"
	"crypto/sha256"
)

type contextKey struct{}

// Evidence is public, bounded identity data after JWS and object authorization.
// Account is empty only for a verified signature by the certificate's key.
type Evidence struct {
	Provisioner string
	Certificate [32]byte
	Account     [32]byte
}

// Bind must only be called after validating the JWS, nonce, target certificate,
// issuing provisioner, and account/name authorization or certificate-key proof.
func Bind(ctx context.Context, provisioner, account string, certificate []byte) context.Context {
	var evidence Evidence
	if provisioner != "" && len(certificate) != 0 {
		evidence.Provisioner = provisioner
		evidence.Certificate = sha256.Sum256(certificate)
		if account != "" {
			evidence.Account = sha256.Sum256([]byte(account))
		}
	}
	return context.WithValue(ctx, contextKey{}, evidence)
}

// Lookup refuses an absent context or substitution of the authorized DER.
func Lookup(ctx context.Context, certificate []byte) (Evidence, bool) {
	if ctx == nil || len(certificate) == 0 {
		return Evidence{}, false
	}
	evidence, ok := ctx.Value(contextKey{}).(Evidence)
	return evidence, ok && evidence.Provisioner != "" && evidence.Certificate == sha256.Sum256(certificate)
}
