// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func bindingIssuer(n byte) registry.IssuerSpec {
	return registry.IssuerSpec{Path: registry.Path{Generation: uuid.New(), Version: registry.Digest{n}, Chain: registry.Digest{n}}, KeyRef: registry.Digest{n}, Profile: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, State: decision.Active}
}

func TestGuidedIssuerAssignments(t *testing.T) {
	a, b := bindingIssuer(1), bindingIssuer(2)
	one, two := a.Path.Generation, b.Path.Generation
	fixed := registry.IssuerBinding{Provisioner: "jwk", Protocol: registry.Native, Fixed: one}
	separate := registry.IssuerBinding{Provisioner: "jwk", Protocol: registry.Native, Fixed: one, Population: "devices", Principals: []registry.Digest{{4}}}
	acme := registry.IssuerBinding{Provisioner: "orders", Protocol: registry.ACME, Fixed: one}
	spec := registry.RevisionSpec{Issuers: []registry.IssuerSpec{a, b}, Bindings: []registry.IssuerBinding{fixed, separate, acme}}
	add := bindingChange{Action: addIssuer, Provisioner: "jwk", To: two}
	_, err := add.selection(spec, provisioner.TypeJWK)
	require.ErrorIs(t, err, registry.ErrConflict)
	add.Population = "devices"
	next, err := add.selection(spec, provisioner.TypeJWK)
	require.NoError(t, err)
	require.Equal(t, one, next.Bindings[1].Default)
	require.Equal(t, []uuid.UUID{one, two}, next.Bindings[1].Allowed)
	require.Equal(t, separate.Principals, next.Bindings[1].Principals)
	require.Equal(t, separate, spec.Bindings[1])
	require.Equal(t, fixed, next.Bindings[0])
	require.Equal(t, acme, next.Bindings[2])
	change := add
	change.Action = defaultIssuer
	_, err = change.selection(spec, provisioner.TypeJWK)
	require.Error(t, err)
	preferred, err := change.selection(next, provisioner.TypeJWK)
	require.NoError(t, err)
	require.Equal(t, two, preferred.Bindings[1].Default)
	require.Equal(t, []uuid.UUID{one, two}, preferred.Bindings[1].Allowed)
	change.Action = moveIssuer
	_, err = change.selection(next, provisioner.TypeJWK)
	require.Error(t, err)
	change.From = one
	moved, err := change.selection(next, provisioner.TypeJWK)
	require.NoError(t, err)
	require.Equal(t, []uuid.UUID{two}, moved.Bindings[1].Allowed)
	require.Equal(t, two, moved.Bindings[1].Default)
	require.Equal(t, []uuid.UUID{one, two}, next.Bindings[1].Allowed)
	for _, adapter := range []provisioner.Type{provisioner.TypeX5C, provisioner.TypeK8sSA, provisioner.TypeOIDC, provisioner.TypeSCEP} {
		_, err = add.selection(spec, adapter)
		require.Error(t, err)
	}
	add.Provisioner = "orders"
	add.Population = ""
	_, err = add.selection(spec, provisioner.TypeACME)
	require.Error(t, err)
	add.Action = moveIssuer
	add.From = uuid.New()
	_, err = add.selection(spec, provisioner.TypeACME)
	require.ErrorIs(t, err, registry.ErrConflict)
	add.From = one
	moved, err = add.selection(spec, provisioner.TypeACME)
	require.NoError(t, err)
	require.Equal(t, two, moved.Bindings[2].Fixed)
	require.Nil(t, moved.Bindings[2].Allowed)
	require.Equal(t, spec.Bindings[:2], moved.Bindings[:2])
}

func TestGuidedIssuerExceptions(t *testing.T) {
	a, b := bindingIssuer(1), bindingIssuer(2)
	b.Profile = decision.Algorithm{Name: "ML-DSA-65"}
	original := decision.Policy{Scope: decision.Scope{Generation: a.Path.Generation, Signer: a.Profile, Subject: decision.Profile{Algorithm: a.Profile}}, CertificateSigning: decision.Permitted, Global: decision.Rights{Issue: decision.Allow, Rekey: decision.Deny}}
	after, err := successorPolicy(original, b)
	require.NoError(t, err)
	require.Equal(t, b.Profile, after.Scope.Signer)
	require.Equal(t, a.Profile, after.Scope.Subject.Algorithm)
	require.Equal(t, original.Global, after.Global)
	for _, row := range []decision.Policy{
		{CertificateSigning: decision.ByException, Exception: &decision.Exception{Approved: true}},
		{CertificateSigning: decision.ByException, Exceptions: []decision.Exception{{Approved: true}, {Approved: true}}},
		{CRLSigning: decision.ByException},
		{CertificateSigning: decision.Permitted, Exception: &decision.Exception{Approved: true}},
	} {
		got, err := successorPolicy(row, b)
		require.ErrorIs(t, err, registry.ErrConflict)
		require.Equal(t, decision.Policy{}, got)
	}
}
