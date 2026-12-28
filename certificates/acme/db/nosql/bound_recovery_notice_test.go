// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestBoundRecoveryNoticeClassification(t *testing.T) {
	for _, tc := range []struct {
		err   error
		cause boundRecoveryCause
	}{
		{nil, 0},
		{acme.ErrPoPFinalizerActive, 0},
		{registry.ErrStore, 0},
		{errors.New("private diagnostic must not become an observation"), 0},
		{authority.ErrACMEIntentUnobserved, boundNoRegistryIntent},
		{registry.ErrUncertain, boundUncertainEffect},
		{acme.ErrPoPResultLate, boundLateResult},
		{authority.ErrACMEResultWithheld, boundWithheldResult},
	} {
		require.Equal(t, tc.cause, boundObservationCause(tc.err))
	}
}

func TestBoundRecoveryNoticeBoundedDeduplication(t *testing.T) {
	store := newEABAccountTestDB(t)
	require.NoError(t, store.ConfigurePoP(2, 2, 32<<10))
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			store.reportBoundPoPRecovery(0, "public-order", boundUncertainEffect)
		})
	}
	group.Wait()
	require.Equal(t, 1, strings.Count(output.String(), "order=public-order cause=effect-uncertain"))
	store.reportBoundPoPRecovery(0, "public-order", boundLateResult)
	store.reportBoundPoPRecovery(0, "public-order", boundUncertainEffect)
	require.Equal(t, 1, strings.Count(output.String(), "order=public-order cause=effect-uncertain"))
	require.Equal(t, 1, strings.Count(output.String(), "order=public-order cause=result-late"))
	before := output.Len()
	store.reportBoundPoPRecovery(-1, "public-order", boundLateResult)
	store.reportBoundPoPRecovery(2, "public-order", boundLateResult)
	store.reportBoundPoPRecovery(0, "injected\nlog", boundLateResult)
	store.reportBoundPoPRecovery(0, "public-order", 255)
	logBoundRecovery("injected\nlog", boundLateResult)
	require.Equal(t, before, output.Len())
	for i := range 100 {
		store.reportBoundPoPRecovery(i%2, fmt.Sprintf("public-order-%d", i), boundUncertainEffect)
		require.LessOrEqual(t, len(store.popRecoveryNotices), 2)
	}
	require.NoError(t, store.ConfigurePoP(1, 1, 32<<10))
	require.NotContains(t, store.popRecoveryNotices, 1)
	store.reportBoundPoPRecovery(0, "", 0)
	store.reportBoundPoPRecovery(1, "", 0)
	require.Empty(t, store.popRecoveryNotices)
}
