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

// Proof identifies the verification actually performed by the ACME handler.
// Zero and unknown values are invalid.
type Proof uint8

const (
	AccountProof Proof = iota + 1
	CertificateKeyProof
)

// Evidence is public, bounded identity data after JWS and object authorization.
type Evidence struct {
	Proof       Proof
	Provisioner string
	Certificate [32]byte
	Account     [32]byte
}

// Bind must only be called after validating the JWS, nonce, target certificate,
// issuing provisioner, and account/name authorization or certificate-key proof.
func Bind(ctx context.Context, proof Proof, provisioner, account string, certificate []byte) context.Context {
	var evidence Evidence
	validProof := proof == AccountProof && account != "" || proof == CertificateKeyProof && account == ""
	if validProof && provisioner != "" && len(certificate) != 0 {
		evidence.Proof = proof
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
