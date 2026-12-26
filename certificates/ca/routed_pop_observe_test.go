// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

func TestRoutedPoPObservationBindings(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, pinned := f.cut(t, "before-journal")
	binding := authority.ACMEOrderBinding{Assignment: *f.order.Assignment, OrderID: f.order.ID,
		AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID, InitialPolicyDigest: sha256.Sum256(f.order.InitialPolicyJSON)}
	read := func(b authority.ACMEOrderBinding, spki []byte, d casapi.KEMIssuanceDecision) (*authority.ObservedACMEResult, error) {
		return f.instance.auth.ObserveACMEKEMResult(t.Context(), b, spki, d)
	}
	result, err := read(binding, f.spki, pinned)
	require.NoError(t, err)
	require.Equal(t, raw, result.Chain())
	when, err := result.KEMResultTime(binding, f.spki, pinned, raw)
	require.NoError(t, err)
	require.False(t, when.IsZero())
	copy := result.Chain()
	copy[0][0] ^= 1
	_, err = result.KEMResultTime(binding, f.spki, pinned, copy)
	require.Error(t, err)
	_, err = result.ResultTime(binding, [32]byte{}, pinned.IssuerFingerprint, pinned.Serial, raw)
	require.Error(t, err)
	require.Error(t, f.instance.auth.ConfirmACMEKEMStored(t.Context(), binding, f.spki, pinned, new(authority.ObservedACMEResult)))
	for _, what := range []string{"account", "order", "provisioner", "policy", "serial", "issuer", "decision", "attribution", "key", "binding", "administration"} {
		t.Run(what, func(t *testing.T) {
			b, d, spki := binding, pinned, bytes.Clone(f.spki)
			switch what {
			case "account":
				b.AccountID += "x"
			case "order":
				b.OrderID += "x"
			case "provisioner":
				b.ProvisionerID += "x"
			case "policy":
				b.InitialPolicyDigest[0] ^= 1
			case "serial":
				d.Serial += "1"
			case "issuer":
				d.IssuerFingerprint[0] ^= 1
			case "decision":
				d.DecisionHash[0] ^= 1
			case "attribution":
				d.AttributionHash = strings.Repeat("a", 64)
			case "key":
				spki[len(spki)-1] ^= 1
			case "administration":
				d.AdminAuthorityID = "other-authority"
				d.AdminRevision = "other-revision"
			case "binding":
				d.OrderBinding = strings.Repeat("b", 64)
			}
			altered, err := read(b, spki, d)
			require.Error(t, err)
			require.Nil(t, altered)
			_, err = result.KEMResultTime(b, spki, d, raw)
			require.Error(t, err)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = f.instance.auth.ObserveACMEKEMResult(ctx, binding, f.spki, pinned)
	require.ErrorIs(t, err, context.Canceled)
	_, err = f.db.RecoverBoundPoPOrder(t.Context(), f.order.AccountID+"x", f.order.ProvisionerID, f.order.ID, f.instance.auth)
	require.Error(t, err)
	_, err = f.db.RecoverBoundPoPOrder(t.Context(), f.order.AccountID, f.order.ProvisionerID+"x", f.order.ID, f.instance.auth)
	require.Error(t, err)
	observed, err := f.db.RecoverBoundPoPOrder(t.Context(), f.order.AccountID, f.order.ProvisionerID, f.order.ID, f.instance.auth)
	require.NoError(t, err)
	require.NotEmpty(t, observed.CertificateID)
}
