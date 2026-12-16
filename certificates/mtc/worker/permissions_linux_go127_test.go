// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux && go1.27

package worker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestLinuxStoreFilesUsePrivateMode(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := ledger.Open(filepath.Join(dir, "journal.db"), origin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, localGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	for _, name := range []string{"journal.db", "guard.db", "view.db",
		"mirror-log.db", "mirror-state.db"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s: mode %04o", name, info.Mode().Perm())
		}
	}
}
