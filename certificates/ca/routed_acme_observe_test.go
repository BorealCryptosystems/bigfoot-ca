// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestObserveACMEResult(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	f.sign(t, true)
	stored, err := f.db.GetClassicLocalSignedResult(t.Context(), f.order.ID)
	require.NoError(t, err)
	read := func(binding authority.ACMEOrderBinding, csr []byte, serial string, issuer [32]byte) (*authority.ObservedACMEResult, error) {
		return f.instance.auth.ObserveACMEResult(t.Context(), binding, csr, serial, issuer)
	}
	result, err := read(f.binding, f.csr.Raw, stored.Serial, stored.IssuerFingerprint)
	require.NoError(t, err)
	require.Equal(t, stored.ChainDER, result.Chain())
	observed, err := result.ResultTime(f.binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, stored.ChainDER)
	require.NoError(t, err)
	require.False(t, observed.IsZero())
	require.True(t, observed.Before(f.order.ExpiresAt))
	copy := result.Chain()
	copy[0][0] ^= 1
	require.Equal(t, stored.ChainDER, result.Chain())
	_, err = result.ResultTime(f.binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, copy)
	require.Error(t, err)
	var absent *authority.ObservedACMEResult
	require.Nil(t, absent.Chain())
	_, err = absent.ResultTime(f.binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, stored.ChainDER)
	require.Error(t, err)
	_, err = new(authority.ObservedACMEResult).ResultTime(f.binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, stored.ChainDER)
	require.Error(t, err)

	for _, change := range []func(*authority.ACMEOrderBinding){
		func(b *authority.ACMEOrderBinding) { b.AccountID += "-foreign" },
		func(b *authority.ACMEOrderBinding) { b.OrderID += "-foreign" },
		func(b *authority.ACMEOrderBinding) { b.ProvisionerID += "-foreign" },
		func(b *authority.ACMEOrderBinding) { b.Assignment.Epoch++ },
		func(b *authority.ACMEOrderBinding) { b.Assignment.Policy[0] ^= 1 },
		func(b *authority.ACMEOrderBinding) { b.InitialPolicyDigest[0] ^= 1 },
	} {
		binding := f.binding
		change(&binding)
		denied, err := read(binding, f.csr.Raw, stored.Serial, stored.IssuerFingerprint)
		require.Error(t, err)
		require.Nil(t, denied)
		_, err = result.ResultTime(binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, stored.ChainDER)
		require.Error(t, err)
	}
	differentCSR := bytes.Clone(f.csr.Raw)
	differentCSR[len(differentCSR)-1] ^= 1
	_, err = read(f.binding, differentCSR, stored.Serial, stored.IssuerFingerprint)
	require.Error(t, err)
	_, err = read(f.binding, f.csr.Raw, stored.Serial+"1", stored.IssuerFingerprint)
	require.Error(t, err)
	issuer := stored.IssuerFingerprint
	issuer[0] ^= 1
	_, err = read(f.binding, f.csr.Raw, stored.Serial, issuer)
	require.Error(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = f.instance.auth.ObserveACMEResult(ctx, f.binding, f.csr.Raw, stored.Serial, stored.IssuerFingerprint)
	require.ErrorIs(t, err, context.Canceled)
	repeated, err := read(f.binding, f.csr.Raw, stored.Serial, stored.IssuerFingerprint)
	require.NoError(t, err)
	again, err := repeated.ResultTime(f.binding, stored.CSRHash, stored.IssuerFingerprint, stored.Serial, stored.ChainDER)
	require.NoError(t, err)
	require.Equal(t, observed, again)
	require.Equal(t, stored.ChainDER, repeated.Chain())
	require.NoError(t, f.issuer.store.Close())
	unavailable, err := read(f.binding, f.csr.Raw, stored.Serial, stored.IssuerFingerprint)
	require.ErrorIs(t, err, registry.ErrClosed)
	require.Nil(t, unavailable)
}
