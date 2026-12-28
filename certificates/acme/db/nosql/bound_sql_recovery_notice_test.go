//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/stretchr/testify/require"
)

// This is the reporter's SQL classification branch, not a SQL recovery test.
// With no underlying database, any accidental table access fails the test.
// The observer and issuer registry are real components.
func TestBoundRecoverySQLNotice(t *testing.T) {
	runtime, _, _ := purgeIssuerRuntime(t)
	observer, _ := newClassicOrderAuthorityForEngine(t, "bbolt", authority.WithIssuerRuntime(runtime))
	store := &DB{sqlShared: true}
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	require.NoError(t, store.ReportBoundClassicRecovery(t.Context(), observer))
	const message = "ACME local recovery scan unavailable: shared SQL registry recovery is not qualified; pending-effect diagnostic skipped"
	require.Contains(t, output.String(), message)
	require.Equal(t, 1, strings.Count(output.String(), message))
	require.NotContains(t, output.String(), "ACME bound recovery ")
	require.NotContains(t, output.String(), "order=")
	before := output.Len()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, store.ReportBoundClassicRecovery(ctx, observer), context.Canceled)
	require.Equal(t, before, output.Len())
}
