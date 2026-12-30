// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"io"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/stretchr/testify/require"
)

func TestIssuerProviderLeases(t *testing.T) {
	pool := &issuerProviderPool{}
	open := func() (apiv1.KeyManager, error) {
		return softkms.New(t.Context(), apiv1.Options{Type: apiv1.SoftKMS})
	}
	first, active, err := pool.acquire("softkms", open)
	require.NoError(t, err)
	var jobs sync.WaitGroup
	errors := make(chan error, 16)
	for i := 0; i < 16; i++ {
		jobs.Go(func() {
			manager, lease, err := pool.acquire("softkms", open)
			if err != nil {
				errors <- err
				return
			}
			if first != manager {
				errors <- io.ErrUnexpectedEOF
			}
			errors <- lease.Close()
			errors <- lease.Close()
		})
	}
	// Drain results while the real provider's leases are released concurrently.
	go func() { jobs.Wait(); close(errors) }()
	for err := range errors {
		require.NoError(t, err)
	}
	require.Len(t, pool.entries, 1)
	require.Equal(t, 1, pool.entries["softkms"].users)
	require.NoError(t, active.Close())
	require.Empty(t, pool.entries)
	_, next, err := pool.acquire("softkms", open)
	require.NoError(t, err)
	require.NoError(t, next.Close())
	require.Empty(t, pool.entries)
}
