// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"
)

func TestLocalMirrorRecordsRefusesFencedOrMissingStore(t *testing.T) {
	if _, err := (&NoSQLJournal{fenced: true}).MirrorRecords(0, 1, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("fenced journal accepted local mirror read: %v", err)
	}
	local := &NoSQLJournal{maxEntryBytes: 1}
	if _, err := local.MirrorRecords(0, 1, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing store accepted local mirror read: %v", err)
	}
}
