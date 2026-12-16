// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"os"
	"testing"

	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// This tests the internal generation precondition on two real SQL handles.
// It does not activate or qualify the public PoP SQL capability.
func TestSQLPoPGenerationRejectsStaleTransition(t *testing.T) {
	configureSQLTestMySQLTLS(t)
	configured := false
	for _, backend := range []struct {
		name string
		env  string
	}{
		{name: "postgresql", env: "BIGFOOT_SQL_TEST_POSTGRES_DSN"},
		{name: "mysql", env: "BIGFOOT_SQL_TEST_MYSQL_DSN"},
	} {
		dsn := os.Getenv(backend.env)
		if dsn == "" {
			continue
		}
		configured = true
		t.Run(backend.name, func(t *testing.T) {
			var clients [2]*DB
			for i := range clients {
				store, err := storage.New(backend.name, dsn)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				clients[i], err = New(store)
				if err != nil {
					t.Fatal(err)
				}
				// Exercise only the private transition helper while the
				// public SQL PoP capability remains closed.
				clients[i].sqlShared = true
				clients[i].popSupported = true
				if err := clients[i].SetPoPSQLConflictRetries(2); err != nil {
					t.Fatal(err)
				}
				if err := clients[i].ConfigurePoP(2, 2, 4096); err != nil {
					t.Fatal(err)
				}
			}
			if err := clients[1].ConfigurePoP(2, 1, 4096); err == nil {
				t.Fatal("different per-account limit was accepted")
			}
			if err := clients[1].ConfigurePoP(1, 1, 4096); err == nil {
				t.Fatal("SQL capacity was changed while instances are active")
			}
			for _, client := range clients {
				client.popMu.Lock()
				if err := client.capturePoPSQLGeneration(); err != nil {
					client.popMu.Unlock()
					t.Fatal(err)
				}
				client.popMu.Unlock()
			}
			key, err := randID()
			if err != nil {
				t.Fatal(err)
			}
			for index, client := range clients {
				client.popMu.Lock()
				tx := new(database.Tx)
				tx.Set(popMetadataTable, []byte("generation-probe-"+key),
					[]byte{byte(index + 1)})
				err := client.updatePoPAtomic(tx)
				client.clearPoPSQLGeneration()
				client.popMu.Unlock()
				if index == 0 && err != nil {
					t.Fatalf("first SQL transition: %v", err)
				}
				if index == 1 && !errors.Is(err, database.ErrCompareFailed) {
					t.Fatalf("stale SQL transition was not refused: %v", err)
				}
			}
			attempts := 0
			err = retryPoPSQLConflictError(context.Background(), clients[0],
				func() error {
					attempts++
					clients[0].popMu.Lock()
					defer clients[0].popMu.Unlock()
					if err := clients[0].capturePoPSQLGeneration(); err != nil {
						return err
					}
					defer clients[0].clearPoPSQLGeneration()
					if attempts == 1 {
						clients[1].popMu.Lock()
						if err := clients[1].capturePoPSQLGeneration(); err != nil {
							clients[1].popMu.Unlock()
							return err
						}
						tx := new(database.Tx)
						tx.Set(popMetadataTable,
							[]byte("retry-race-"+key), []byte("first"))
						err := clients[1].updatePoPAtomic(tx)
						clients[1].clearPoPSQLGeneration()
						clients[1].popMu.Unlock()
						if err != nil {
							return err
						}
					}
					tx := new(database.Tx)
					tx.Set(popMetadataTable,
						[]byte("retry-race-"+key), []byte("second"))
					return clients[0].updatePoPAtomic(tx)
				})
			if err != nil || attempts != 2 {
				t.Fatalf("whole-intent SQL retry: attempts=%d error=%v", attempts, err)
			}
			cleanupPoison := func() {
				tx := new(database.Tx)
				tx.Del(popMetadataTable, []byte(popSQLPoisonKey))
				if err := clients[0].db.Update(tx); err != nil {
					t.Errorf("remove SQL PoP quarantine: %v", err)
				}
			}
			t.Cleanup(cleanupPoison)
			clients[0].popMu.Lock()
			if err := clients[0].capturePoPSQLGeneration(); err != nil {
				clients[0].popMu.Unlock()
				t.Fatal(err)
			}
			clients[0].popMu.Unlock()
			poison := new(database.Tx)
			poison.Set(popMetadataTable, []byte(popSQLPoisonKey), []byte("repair"))
			if err := clients[1].db.Update(poison); err != nil {
				t.Fatal(err)
			}
			clients[0].popMu.Lock()
			blocked := new(database.Tx)
			blocked.Set(popMetadataTable, []byte("poison-probe-"+key), []byte("x"))
			err = clients[0].updatePoPAtomic(blocked)
			clients[0].clearPoPSQLGeneration()
			clients[0].popMu.Unlock()
			if !errors.Is(err, database.ErrCompareFailed) {
				t.Fatalf("SQL PoP quarantine did not fence a concurrent writer: %v", err)
			}
			if err := clients[1].capturePoPSQLGeneration(); err == nil {
				t.Fatal("SQL PoP quarantine allowed a fresh writer")
			}
		})
	}
	if !configured {
		t.Skip("no isolated SQL integration database configured")
	}
}
