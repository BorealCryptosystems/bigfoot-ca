// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package mandate carries the authorized CSR across an internal adapter.
// It has no wire representation. Only trusted protocol handlers may bind
// a request, after validating the credential and determining its provider.
package mandate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

type contextKey struct{}

// Source distinguishes independent authorization flows.
type Source string

const (
	SCEP        Source = "scep"
	SSHIdentity Source = "ssh-identity"
	X5CProof    Source = "x5c-proof"
)

// Binding identifies one authorization without retaining credentials.
type Binding struct {
	Source     Source
	Provider   provisioner.Interface
	CSR, Proof [sha256.Size]byte
	Principal  [sha256.Size]byte
}

// Bind returns a context restricted to the exact signed request and
// authorizing provisioner. Invalid input masks any outer mandate.
func Bind(ctx context.Context, source Source, der []byte, proof string, options []provisioner.SignOption) context.Context {
	var b Binding
	if len(der) > 0 && proof != "" {
		for _, o := range options {
			if p, ok := o.(provisioner.Interface); ok {
				if b.Provider != nil || p == nil {
					return context.WithValue(ctx, contextKey{}, Binding{})
				}
				b = Binding{Source: source, Provider: p, CSR: sha256.Sum256(der), Proof: sha256.Sum256([]byte(proof))}
			}
		}
	}
	return context.WithValue(ctx, contextKey{}, b)
}

// Lookup rejects missing mandates, CSR substitution and method changes.
func Lookup(ctx context.Context, csr *x509.CertificateRequest) (Binding, bool) {
	if ctx == nil || csr == nil {
		return Binding{}, false
	}
	b, ok := ctx.Value(contextKey{}).(Binding)
	if !ok || b.Provider == nil || b.CSR != sha256.Sum256(csr.Raw) {
		return Binding{}, false
	}
	method := provisioner.MethodFromContext(ctx)
	switch b.Source {
	case SCEP:
		_, ok = b.Provider.(*provisioner.SCEP)
		return b, ok && method == provisioner.SignMethod
	case SSHIdentity:
		return b, method == provisioner.SignIdentityMethod
	case X5CProof:
		_, ok = b.Provider.(*provisioner.X5C)
		return b, ok && method == provisioner.SignMethod
	}
	return Binding{}, false
}

type challengeKey struct{}
type challenge struct{ csr, transaction [sha256.Size]byte }

// AfterChallenge records the CSR and public transaction identifier that
// passed SCEP challenge authorization. It retains no challenge password.
func AfterChallenge(ctx context.Context, der []byte, transaction string) context.Context {
	return context.WithValue(ctx, challengeKey{}, challenge{sha256.Sum256(der), sha256.Sum256([]byte(transaction))})
}

// BindSCEP requires the same authenticated transaction at the point where
// the provisioner's template and validators have been assembled.
func BindSCEP(ctx context.Context, der []byte, transaction string, options []provisioner.SignOption) context.Context {
	c, ok := ctx.Value(challengeKey{}).(challenge)
	if !ok || c.csr != sha256.Sum256(der) || c.transaction != sha256.Sum256([]byte(transaction)) {
		return context.WithValue(ctx, contextKey{}, Binding{})
	}
	return Bind(ctx, SCEP, der, transaction, options)
}

// WithPrincipal binds the credential identity already verified by the adapter.
// A zero identity masks the mandate instead of falling back to CSR ownership.
func WithPrincipal(ctx context.Context, principal [sha256.Size]byte) context.Context {
	b, ok := ctx.Value(contextKey{}).(Binding)
	if !ok || principal == ([sha256.Size]byte{}) {
		return context.WithValue(ctx, contextKey{}, Binding{})
	}
	b.Principal = principal
	return context.WithValue(ctx, contextKey{}, b)
}
