// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Remove only the stored result after real issuance. The trusted SDK retains
// the storage cause, while the public problem must disclose no store details.
func TestBoundACMECompletedDiagnostic(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			request, err := casapi.ParseSignatureRequest(f.csr.Raw, composite.DERLimits{
				MaxBytes:    composite.MaxTransportChainDERBytes,
				MaxDepth:    32,
				MaxElements: 10000,
			})
			require.NoError(t, err)
			require.NoError(t, f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov))
			require.Equal(t, acme.StatusValid, f.order.Status)
			owner := f.instance.auth.GetDatabase().(*certdb.DB)
			table, key := []byte("acme_classic_finalization_result"), []byte(f.order.ID)
			result, err := owner.Get(table, key)
			require.NoError(t, err)
			require.NoError(t, owner.Del(table, key))
			err = f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov)
			var problem *acme.Error
			require.ErrorAs(t, err, &problem)
			// ACME exposes its private cause through Cause(), separately
			// from the serialized problem document.
			require.ErrorIs(t, problem.Cause(), database.ErrNotFound)
			wire, marshalErr := json.Marshal(problem)
			require.NoError(t, marshalErr)
			require.NotContains(t, string(wire), database.ErrNotFound.Error())
			require.NotContains(t, string(wire), "acme_classic_finalization_result")
			require.NoError(t, owner.Set(table, key, result))
			require.NoError(t, f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov))
			ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(f.order.AccountID))), 0, 10)
			require.NoError(t, err)
			require.Len(t, ids, 1)
		})
	}
}

// A malformed persisted schema marker must keep its diagnostic at the SDK
// boundary and refuse signing. Restoring it enables the original operation.
func TestBoundACMESchemaDiagnostic(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	request, err := casapi.ParseSignatureRequest(f.csr.Raw, composite.DERLimits{
		MaxBytes:    composite.MaxTransportChainDERBytes,
		MaxDepth:    32,
		MaxElements: 10000,
	})
	require.NoError(t, err)
	owner := f.instance.auth.GetDatabase().(*certdb.DB)
	table, key := []byte("acme_order_schema_v3"), []byte("complete")
	marker, err := owner.Get(table, key)
	require.NoError(t, err)
	require.NoError(t, owner.Set(table, key, []byte("bad")))
	err = f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov)
	require.ErrorContains(t, err, "bounded value exceeds limit")
	_, absent := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, absent, registry.ErrMissing)
	invalid := append([]byte(nil), marker...)
	require.NotEmpty(t, invalid)
	invalid[0] ^= 1
	require.NoError(t, owner.Set(table, key, invalid))
	err = f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov)
	require.ErrorContains(t, err, "invalid ACME order schema marker")
	_, absent = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, absent, registry.ErrMissing)
	require.NoError(t, owner.Set(table, key, marker))
	require.NoError(t, f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov))
}
