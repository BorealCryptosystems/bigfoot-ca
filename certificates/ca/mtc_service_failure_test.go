// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/stretchr/testify/require"
)

// Pure permission-state transitions: the real stores, HTTP services, signatures
// and CRLs are exercised separately by the checkpoint-failure integration tests.
func TestMTCServiceFailurePermissions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failure     error
		maintenance bool
	}{
		{"remote availability", transport.ErrRemote, true},
		{"divergent state", worker.ErrDivergent, false},
		{"unexplained stop", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &mtcServices{gate: &mtcIssuerGate{}}
			s.gate.service.Store(&mtcGateContext{ctx: t.Context()})
			s.gate.active.Store(true)
			s.gate.maintenance.Store(true)
			failure := s.serviceResult("checkpoint", t.Context(), tc.failure)
			require.Error(t, failure)
			require.False(t, s.gate.available())
			require.True(t, s.gate.readable())
			require.Equal(t, tc.maintenance, s.gate.maintenanceAvailable())
			if tc.failure != nil {
				require.True(t, errors.Is(failure, tc.failure))
			}
			require.Equal(t, failure, (&CA{mtc: s}).MTCServiceError())
			require.Error(t, s.serviceResult("later integrity failure", t.Context(), worker.ErrDivergent))
			require.False(t, s.gate.maintenanceAvailable())
			require.Equal(t, failure, (&CA{mtc: s}).MTCServiceError())
		})
	}
	s := &mtcServices{gate: &mtcIssuerGate{}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, s.serviceResult("explicit shutdown", ctx, context.Canceled))
	require.NoError(t, (&CA{mtc: s}).MTCServiceError())
}
