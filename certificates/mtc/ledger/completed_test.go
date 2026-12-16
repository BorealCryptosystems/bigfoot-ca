// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestCompletedCertificateFirstWriterPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	origin := "oid/1.3.6.1.4.1.32473.1.0.1"
	j, err := Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	id[0] = 1
	if _, err := j.AppendIssuance(id, func(uint64) ([]byte, []byte, error) {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: []byte("entry"),
		})
		return entry, []byte("unsigned TBS"), err
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := j.CompletedCertificate(id, 32); err != nil || found {
		t.Fatalf("uncompleted issuance: found=%v err=%v", found, err)
	}
	first := []byte("first DER")
	serial := uint64(1 << 48)
	if got, err := j.SaveCompletedCertificate(id, serial, first, 32); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("first completion: %q, %v", got, err)
	}
	if got, err := j.SaveCompletedCertificate(id, serial, []byte("later DER"), 32); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("second completion changed DER: %q, %v", got, err)
	}
	var unknown [32]byte
	unknown[0] = 2
	if _, err := j.SaveCompletedCertificate(unknown, serial+1, first, 32); err == nil {
		t.Fatal("certificate saved without an issuance intent")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if got, found, err := j.CompletedCertificate(id, 32); err != nil || !found || !bytes.Equal(got, first) {
		t.Fatalf("reopened completion: %q, found=%v err=%v", got, found, err)
	}
	if _, _, err := j.CompletedCertificate(id, len(first)-1); err == nil {
		t.Fatal("stored certificate bypassed current size bound")
	}
	if found, err := j.ContainsCompletedSerial(serial); err != nil || !found {
		t.Fatalf("completed serial missing: %v, %v", found, err)
	}
	if found, err := j.ContainsCompletedSerial(serial + 1); err != nil || found {
		t.Fatalf("unissued serial present: %v, %v", found, err)
	}
	if match, err := j.MatchesCompletedCertificate(serial, first); err != nil || !match {
		t.Fatalf("exact completed DER missing: %v, %v", match, err)
	}
	if match, err := j.MatchesCompletedCertificate(serial, []byte("later DER")); err != nil || match {
		t.Fatalf("same serial accepted with another DER: %v, %v", match, err)
	}
	if match, err := j.MatchesCompletedCertificate(serial+1, first); err != nil || match {
		t.Fatalf("unissued serial accepted with completed DER: %v, %v", match, err)
	}
}
