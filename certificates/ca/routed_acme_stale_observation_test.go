// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/stretchr/testify/require"
)

// A real observer can retain a processing snapshot while another observer
// commits the safe refusal. Refresh must report that durable terminal state.
func TestBoundACMEStaleProcessingObservation(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			f.reserveOnly(t)
			stale, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stale.Status)
			aborted, err := f.db.AbortClassicLocalBeforeSigning(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusInvalid, aborted.Status)
			require.NoError(t, stale.UpdateStatus(t.Context(), f.db))
			require.Equal(t, acme.StatusInvalid, stale.Status)
			require.Empty(t, stale.CertificateID)
			require.Equal(t, aborted.Error.Type, stale.Error.Type)
		})
	}
}
