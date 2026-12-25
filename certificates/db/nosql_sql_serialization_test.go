// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"testing"

	"github.com/smallstep/nosql/sqltest"
)

func TestBigfootPostgreSQLRetriesRealSerializationAbort(t *testing.T) {
	sqltest.CheckSerializationAbort(t, newSQLCASTable)
}
