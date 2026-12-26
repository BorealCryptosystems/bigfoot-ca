// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"path"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestBoundACMEAbandonmentReplacementClaim(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, engaged := range []bool{false, true} {
			label := "before-departure"
			if engaged {
				label = "after-departure"
			}
			t.Run(engine+"/"+label, func(t *testing.T) {
				f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
				ctx := t.Context()
				ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
				require.NoError(t, err)
				require.NoError(t, f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr))
				first, err := f.public.client.GetOrderContext(ctx, f.public.location)
				require.NoError(t, err)
				leaf, _, err := f.public.client.GetCertificateContext(ctx, first.CertificateURL)
				require.NoError(t, err)
				replaces, err := acme.ARIIdentifier(leaf)
				require.NoError(t, err)
				payload, err := json.Marshal(map[string]any{"identifiers": f.order.Identifiers, "replaces": replaces})
				require.NoError(t, err)
				public, err := f.public.client.NewTrackedOrderContext(ctx, payload)
				require.NoError(t, err)
				order, err := f.db.GetOrder(ctx, path.Base(public.ID))
				require.NoError(t, err)
				for _, id := range order.AuthorizationIDs {
					authorization, err := f.db.GetAuthorization(ctx, id)
					require.NoError(t, err)
					authorization.Status = acme.StatusValid
					require.NoError(t, f.db.UpdateValidatedAuthorization(ctx, authorization))
				}
				require.NoError(t, order.UpdateStatus(ctx, f.db))
				require.Equal(t, acme.StatusReady, order.Status)
				f.order, f.public.location = order, public.ID
				f.binding = authority.ACMEOrderBinding{
					Assignment:          *order.Assignment,
					OrderID:             order.ID,
					AccountID:           order.AccountID,
					ProvisionerID:       order.ProvisionerID,
					InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON),
				}
				intent, digest := f.reserveOnly(t)
				if engaged {
					require.NoError(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))
				}
				_, err = f.public.client.NewTrackedOrderContext(ctx, payload)
				require.Error(t, err, "exclusive predecessor claim must remain held")
				f.reopen(t)
				observed, err := f.public.client.GetOrderContext(ctx, f.public.location)
				require.NoError(t, err)
				next, err := f.public.client.NewTrackedOrderContext(ctx, payload)
				if engaged {
					require.Equal(t, acme.StatusProcessing, observed.Status)
					require.Error(t, err, "unknown issuance cannot release the predecessor")
				} else {
					require.Equal(t, acme.StatusInvalid, observed.Status)
					require.NoError(t, err, "proven abandonment must release the predecessor")
					require.NotEqual(t, public.ID, next.ID)
				}
			})
		}
	}
}
