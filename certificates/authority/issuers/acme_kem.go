// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Separate subject sources prevent an unsigned KEM key from entering the
// signed-CSR path. Only trusted adapters may construct a KEM authorization.
type leafSubject interface {
	key(*registry.Store, registry.Request) ([]byte, error)
	prepare(*x509.Certificate, []byte, []byte) (*composite.RoutedLeaf, error)
}

type signedLeafSubject []byte
type kemLeafSubject []byte

func (s signedLeafSubject) key(store *registry.Store, r registry.Request) ([]byte, error) {
	if len(s) > limits().MaxBytes {
		return nil, registry.ErrInvalid
	}
	return nativeSubject(store, r, s)
}

func (s signedLeafSubject) prepare(template *x509.Certificate, issuer, spki []byte) (*composite.RoutedLeaf, error) {
	return composite.PrepareRoutedLeaf(template, issuer, spki, limits())
}

func (k kemLeafSubject) key(_ *registry.Store, r registry.Request) ([]byte, error) {
	if len(k) == 0 || len(k) > limits().MaxBytes || r.Protocol != registry.ACME ||
		r.Operation != "" || r.CSRHash != (registry.Digest{}) {
		return nil, ErrProof
	}
	key, err := mlkem.ParseSPKI(k)
	if err != nil {
		return nil, ErrProof
	}
	spki, err := mlkem.MarshalSPKI(key)
	if err != nil || !bytes.Equal(spki, k) {
		return nil, ErrProof
	}
	return spki, nil
}

func (k kemLeafSubject) prepare(template *x509.Certificate, issuer, spki []byte) (*composite.RoutedLeaf, error) {
	return composite.PrepareRoutedKEMLeaf(template, issuer, spki, limits())
}

// IssueACMEKEM accepts only an authenticated order with its verified KEM
// possession proof. spki is the exact immutable order key, never a CSR.
// classify rechecks the real order and proof after rendering; dispatch claims
// the order once before the registry can engage a private operation.
func (c *Catalog) IssueACMEKEM(ctx context.Context, guard *registry.Guard, s *registry.Store,
	head registry.Revision, auth registry.Authorization, spki []byte, template *x509.Certificate,
	classify ACMEClassification, dispatch func(context.Context, int, int) error,
) (registry.Result, error) {
	r, f := auth.Original, auth.Facts
	if r.Protocol != registry.ACME || r.Operation != "" || r.Previous != uuid.Nil ||
		r.CSRHash != (registry.Digest{}) || len(spki) == 0 || len(spki) > limits().MaxBytes ||
		f.Intent != "" || f.Previous != nil || f.Scope.Protocol != decision.ACME ||
		f.Proof != decision.OrderAndKEM || f.Account == "" ||
		r.Account != sha256.Sum256([]byte(f.Account)) || r.Order == (registry.Digest{}) ||
		classify == nil || dispatch == nil {
		return registry.Result{}, registry.ErrInvalid
	}
	return c.issueSubject(ctx, guard, s, head, auth, kemLeafSubject(bytes.Clone(spki)), template, dispatch, classify)
}

func issuanceSubjectKey(a registry.Authorization, spki []byte) (crypto.PublicKey, decision.Algorithm, error) {
	if a.Original.Protocol == registry.ACME && a.Facts.Proof == decision.OrderAndKEM {
		key, err := mlkem.ParseSPKI(spki)
		if err != nil {
			return nil, decision.Algorithm{}, ErrProof
		}
		return key, decision.Algorithm{Name: string(key.Profile())}, nil
	}
	return decision.ParseSigningKey(spki)
}
