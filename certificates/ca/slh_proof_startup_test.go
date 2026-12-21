// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

type slhProofCloseTrackingDB struct {
	db.AuthDB
	closed bool
}

func (database *slhProofCloseTrackingDB) Shutdown() error {
	database.closed = true
	return database.AuthDB.Shutdown()
}

func TestSLHProofHTTPGateKeepsBorrowedDatabaseOpen(t *testing.T) {
	configuration, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	configuration.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	configuration.AuthorityConfig.AuthorityID = ""
	configuration.DB = &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "proof.db"),
	}
	store, err := db.New(configuration.DB)
	if err != nil {
		t.Fatal(err)
	}
	tracked := &slhProofCloseTrackingDB{AuthDB: store}
	t.Cleanup(func() { _ = store.Shutdown() })
	if _, err := New(configuration, WithDatabase(tracked)); err == nil ||
		!strings.Contains(err.Error(), "authority.authorityId") {
		t.Fatalf("HTTP SLH-DSA gate was not reached: %v", err)
	}
	if tracked.closed {
		t.Fatal("rejected authority closed its borrowed database")
	}
	if _, err := store.GetCertificate("missing"); !database.IsErrNotFound(err) {
		t.Fatalf("borrowed database is unavailable after rejection: %v", err)
	}
}
