// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// These are input-validation unit tests, not simulated database observations.
func TestClassicProcessingObservationValidation(t *testing.T) {
	original := Order{
		ID: "order", AccountID: "account", ProvisionerID: "provisioner",
		Status: StatusProcessing,
	}
	for _, test := range []struct {
		name   string
		change func(*Order) *Order
	}{
		{"nil", func(*Order) *Order { return nil }},
		{"order", func(o *Order) *Order { o.ID = "foreign"; return o }},
		{"account", func(o *Order) *Order { o.AccountID = "foreign"; return o }},
		{"provisioner", func(o *Order) *Order { o.ProvisionerID = "foreign"; return o }},
		{"mtc", func(o *Order) *Order { o.MTC = &MTCOrderBinding{}; return o }},
		{"pop", func(o *Order) *Order { o.PoP = &PoPOrderBinding{}; return o }},
		{"pending", func(o *Order) *Order { o.Status = StatusPending; return o }},
		{"ready", func(o *Order) *Order { o.Status = StatusReady; return o }},
		{"unknown", func(o *Order) *Order { o.Status = Status("unexpected"); return o }},
	} {
		t.Run(test.name, func(t *testing.T) {
			current, fresh := original, original
			handled, err := current.acceptClassicProcessingObservation(test.change(&fresh), nil)
			require.True(t, handled)
			require.Error(t, err)
			require.Equal(t, original, current)
		})
	}
	for _, status := range []Status{StatusProcessing, StatusValid, StatusInvalid} {
		t.Run(string(status), func(t *testing.T) {
			current, fresh := original, original
			fresh.Status = status
			handled, err := current.acceptClassicProcessingObservation(&fresh, nil)
			require.True(t, handled)
			require.NoError(t, err)
			require.Equal(t, fresh, current)
		})
	}
	for _, cause := range []error{ErrNotFound, fmt.Errorf("format unavailable: %w", ErrNotFound), context.Canceled} {
		current := original
		handled, err := current.acceptClassicProcessingObservation(nil, cause)
		if cause == context.Canceled {
			require.True(t, handled)
			require.ErrorIs(t, err, cause)
		} else {
			require.False(t, handled)
			require.NoError(t, err)
		}
		require.Equal(t, original, current)
	}
}
