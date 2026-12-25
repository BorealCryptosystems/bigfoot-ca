// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/sha256"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

func TestSQLDriverBoundary(t *testing.T) {
	for _, store := range []nosql.DB{nil, (*mysql.DB)(nil), (*postgresql.DB)(nil), &database.NotSupportedDB{}} {
		const source = "unused"
		owner := &DB{DB: store, sqlSchemaValidationOnly: true, sqlSource: sha256.Sum256([]byte(source))}
		if _, err := owner.EnableMySQLSLHProofCertificateIndex(source, ""); err == nil {
			t.Fatal("invalid MySQL proof adapter")
		}
		if _, err := owner.EnablePostgreSQLSLHProofCertificateIndex(source, ""); err == nil {
			t.Fatal("invalid PostgreSQL proof adapter")
		}
		if records, ok := store.(database.ProofRecords); ok {
			for _, format := range []proofFormat{postgresProofFormat, mysqlProofFormat} {
				view := &sqlProofStore{records: records, format: format}
				if view.available() {
					t.Fatal("typed nil proof store is available")
				}
			}
		}
		if sqlBackend(store) != "" || owner.CanCheckClientRevocation() || owner.qualifiedCRLOwnership() ||
			owner.EnsureClassicSQLValueCapacity([]byte("test"), 64, false) == nil ||
			owner.VerifyACMESQLTransportCapacity(64) == nil {
			t.Fatalf("unsupported SQL adapter %T exposed a service capability", store)
		}
	}
	for name, store := range map[string]nosql.DB{nosql.MySQLDriver: &mysql.DB{}, nosql.PostgreSQLDriver: &postgresql.DB{}} {
		if _, disabled := store.(*database.NotSupportedDB); disabled {
			if sqlBackend(store) != "" {
				t.Fatal("disabled adapter recognized")
			}
			continue
		}
		if sqlBackend(store) != name {
			t.Fatalf("missing adapter %s", name)
		}
	}
}
