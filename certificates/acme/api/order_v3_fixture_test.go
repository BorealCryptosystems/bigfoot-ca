// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"testing"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/smallstep/nosql"
)

// initializeEmptyACMEOrdersV3Test uses the same atomic publication as a new
// authority store. A legacy marker alone cannot enable v3 order writes.
func initializeEmptyACMEOrdersV3Test(t *testing.T, store nosql.DB,
	db *acmeNoSQL.DB,
) {
	t.Helper()
	roleTable := []byte("test_acme_authority_role")
	if err := store.CreateTable(roleTable); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeEmptyOrdersV3(context.Background(),
		acmeNoSQL.OrderV3Limits{}, roleTable, []byte("role"),
		[]byte("test")); err != nil {
		t.Fatal(err)
	}
}
