// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

func TestGenerationContinuityFromRealJournal(t *testing.T) {
	entries := make([][]byte, 4)
	for i := range entries {
		var err error
		entries[i], err = merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{byte(i + 1)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	document, reference, _, now := generationEvidenceFixtureForEntries(t, entries)
	sourceStore := openGenerationTestDomain(t, "bbolt", generationConfiguration)
	for _, table := range [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()} {
		if err := sourceStore.db.CreateTable(table); err != nil {
			t.Fatal(err)
		}
	}
	origin, err := certificate.LogOrigin(document.Instance.CAID, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx := new(database.Tx)
	if _, err := ledger.AddInitialNoSQLJournalState(tx, origin); err != nil {
		t.Fatal(err)
	}
	if err := sourceStore.db.Update(tx); err != nil {
		t.Fatal(err)
	}
	journal, err := ledger.OpenLocalNoSQLJournal(sourceStore.db, origin, 4, 65535, 65535)
	if err != nil {
		t.Fatal(err)
	}
	for i, entry := range entries {
		index, err := journal.AppendAuthorizedIssuance([32]byte{byte(i + 1)}, func(uint64) ([]byte, []byte, error) {
			return entry, []byte("public fixture receipt"), nil
		}, func(actual uint64, receipt []byte) error {
			if actual != uint64(i) || !bytes.Equal(receipt, []byte("public fixture receipt")) {
				return ErrState
			}
			return nil
		})
		if err != nil || index != uint64(i) {
			t.Fatal("journal setup", err)
		}
	}
	before, err := journal.State()
	if err != nil {
		t.Fatal(err)
	}
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[uint16]GenerationTreeSource{1: journal}
	for run := 0; run < 2; run++ {
		heads, err := store.ExportGenerationHeads(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := EncodeGenerationHeads(heads, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		heads, err = DecodeGenerationHeads(encoded, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		payload, approval, _ := localGenerationInput(t, document, nil, now)
		evidence, err := BuildGenerationContinuity(t.Context(), heads, payload, []GenerationLogEvidence{reference}, sources, now, 1<<20)
		if err != nil {
			t.Fatal("real journal continuity", err)
		}
		prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, evidence, now)
		if err != nil {
			t.Fatal("built evidence refused by independent preparation", err)
		}
		if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
			t.Fatal(err)
		}
		if run == 1 {
			badHeads := heads
			badHeads.Heads = append([]GenerationHead(nil), heads.Heads...)
			badHeads.Heads[0].Root[0] ^= 1
			if _, err := BuildGenerationContinuity(t.Context(), badHeads, payload, []GenerationLogEvidence{reference}, sources, now, 1<<20); err == nil {
				t.Fatal("foreign destination root accepted")
			}
		}
		var nilJournal *ledger.NoSQLJournal
		if _, err := BuildGenerationContinuity(t.Context(), heads, payload, []GenerationLogEvidence{reference}, map[uint16]GenerationTreeSource{1: nilJournal}, now, 1<<20); err == nil {
			t.Fatal("typed nil source accepted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := BuildGenerationContinuity(ctx, heads, payload, []GenerationLogEvidence{reference}, sources, now, 1<<20); !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost", err)
		}
		document.PolicyVersion++
	}
	after, err := journal.State()
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("continuity construction changed journal", err)
	}
}
