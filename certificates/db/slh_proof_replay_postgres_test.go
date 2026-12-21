//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func randomPostgreSQLReplayID(t *testing.T) string {
	t.Helper()
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(value[:])
}

func TestPostgreSQLSLHProofReplayRejectsUnavailableStore(t *testing.T) {
	if _, err := NewPostgreSQLSLHProofReplayStore(nil,
		"postgresql", "postgres://localhost/example", ""); err == nil {
		t.Fatal("nil PostgreSQL driver was accepted")
	}
	var absent postgreSQLSLHProofReplayStore
	if reserved, err := absent.ReserveSLHProof("authority", "subject",
		"jti", "proof", time.Now().Add(time.Minute)); err == nil || reserved {
		t.Fatal("unavailable PostgreSQL store admitted a proof")
	}
	if err := absent.Close(); err != nil {
		t.Fatal("closing an absent PostgreSQL store failed")
	}
}

// This integration test requires a real, dedicated PostgreSQL database. Run
// it with BIGFOOT_TEST_SLH_POSTGRES_DSN pointing to that database; no server is
// simulated. The two db.New calls create independent client connections.
func TestPostgreSQLSLHProofReplayTwoInstances(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_TEST_SLH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("BIGFOOT_TEST_SLH_POSTGRES_DSN is absent")
	}
	open := func() (*DB, *postgreSQLSLHProofReplayStore) {
		t.Helper()
		value, err := New(&Config{Type: "postgresql", DataSource: dsn})
		if err != nil {
			t.Fatal("opening the PostgreSQL test database failed")
		}
		base, ok := value.(*DB)
		if !ok {
			t.Fatal("PostgreSQL test database has unexpected type")
		}
		store, err := NewPostgreSQLSLHProofReplayStore(base,
			"postgresql", dsn, "")
		if err != nil {
			_ = base.Shutdown()
			t.Fatalf("opening the PostgreSQL replay store failed: %v", err)
		}
		return base, store
	}
	firstDB, first := open()
	defer firstDB.Shutdown()
	defer first.Close()
	secondDB, second := open()
	defer secondDB.Shutdown()
	defer second.Close()

	authorityID := randomPostgreSQLReplayID(t)
	jti := randomPostgreSQLReplayID(t)
	expires := time.Now().Add(2 * time.Minute)
	var successes, refusals, failures atomic.Int32
	var group sync.WaitGroup
	for index := 0; index < 32; index++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			store := first
			if index%2 == 1 {
				store = second
			}
			reserved, err := store.ReserveSLHProof(authorityID,
				"subject", jti, "signed-proof", expires)
			switch {
			case err != nil:
				failures.Add(1)
			case reserved:
				successes.Add(1)
			default:
				refusals.Add(1)
			}
		}(index)
	}
	group.Wait()
	if successes.Load() != 1 || refusals.Load() != 31 ||
		failures.Load() != 0 {
		t.Fatalf("concurrent reservations: success=%d refusal=%d failure=%d",
			successes.Load(), refusals.Load(), failures.Load())
	}

	thirdDB, third := open()
	defer thirdDB.Shutdown()
	defer third.Close()
	if reserved, err := third.ReserveSLHProof(authorityID,
		"another-subject", jti, "signed-proof", expires); err != nil || reserved {
		t.Fatalf("replay after new connection: reserved=%t err=%v", reserved, err)
	}
	if reserved, err := third.ReserveSLHProof(randomPostgreSQLReplayID(t),
		"subject", jti, "signed-proof", expires); err != nil || !reserved {
		t.Fatalf("separate logical authority: reserved=%t err=%v", reserved, err)
	}
	if reserved, err := third.ReserveSLHProof(authorityID,
		"subject", randomPostgreSQLReplayID(t), "signed-proof",
		time.Now().Add(-time.Second)); err == nil || reserved {
		t.Fatal("expired proof was reserved")
	}
	if err := third.Close(); err != nil {
		t.Fatal("closing PostgreSQL replay store failed")
	}
	if reserved, err := third.ReserveSLHProof(authorityID,
		"subject", randomPostgreSQLReplayID(t), "signed-proof",
		expires); err == nil || reserved {
		t.Fatal("closed PostgreSQL replay store admitted a proof")
	}
}
