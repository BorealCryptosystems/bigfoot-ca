// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/stretchr/testify/require"
)

func TestCRLScopeRejectsUnavailableJournal(t *testing.T) {
	for _, engine := range []*Issuer{
		nil, {}, {journal: (*ledger.Journal)(nil)}, {journal: (*ledger.NoSQLJournal)(nil)},
	} {
		_, err := engine.CRLOrigin(t.Context())
		require.ErrorIs(t, err, ErrInvalid)
		_, err = engine.ContainsCRLSerial(t.Context(), 1<<48)
		require.ErrorIs(t, err, ErrInvalid)
	}
}
