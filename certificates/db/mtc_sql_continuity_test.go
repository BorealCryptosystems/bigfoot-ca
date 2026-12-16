// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestMTCRevocationContinuityDetectsChangedRows(t *testing.T) {
	store := openCRLTestDB(t, crlTestConfig(t, "bbolt"))
	defer store.Shutdown()
	empty, err := store.mtcRevocationDigest(nil, nil)
	if err != nil || empty != [32]byte{} {
		t.Fatalf("empty revocation digest: %x, %v", empty, err)
	}
	wire, err := json.Marshal(RevokedCertificateInfo{Serial: "7"})
	if err != nil {
		t.Fatal(err)
	}
	wanted, err := store.mtcRevocationDigest([]byte("7"), wire)
	if err != nil || wanted == empty {
		t.Fatalf("planned revocation digest: %x, %v", wanted, err)
	}
	if err := store.Set(revokedCertsTable, []byte("7"), wire); err != nil {
		t.Fatal(err)
	}
	current, err := store.mtcRevocationDigest(nil, nil)
	if err != nil || current != wanted {
		t.Fatalf("stored revocation digest: %x, %v", current, err)
	}
	if _, err := store.mtcRevocationDigest([]byte("7"), wire); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate revocation accepted: %v", err)
	}
	if err := store.Set(revokedCertsTable, []byte("8"), wire); err != nil {
		t.Fatal(err)
	}
	if _, err := store.mtcRevocationDigest(nil, nil); err == nil {
		t.Fatal("revocation with a mismatched serial was accepted")
	}
}
