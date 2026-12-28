// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
)

func randomSLHReplayField(t *testing.T) string {
	t.Helper()
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func TestSLHProofReplayLocalAtomicAndPersistent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "replay")
			if driver == "bbolt" {
				path += ".db"
			}
			configuration := &Config{Type: driver, DataSource: path}
			opened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			store := opened.(*DB)
			if _, err := store.List(slhProofReplayTable); !database.IsErrNotFound(err) {
				t.Fatalf("SLH replay table created before activation: %v", err)
			}
			closed := false
			t.Cleanup(func() {
				if !closed {
					if err := store.Shutdown(); err != nil {
						t.Error(err)
					}
				}
			})
			replay, err := NewLocalSLHProofReplayStore(store, driver)
			if err != nil {
				t.Fatal(err)
			}
			authorityID := randomSLHReplayField(t)
			subject := randomSLHReplayField(t)
			jti := randomSLHReplayField(t)
			compact := randomSLHReplayField(t)
			expiry := time.Now().Add(2 * time.Minute)
			const requests = 32
			var wg sync.WaitGroup
			var accepted atomic.Int32
			var rejected atomic.Int32
			var failed atomic.Int32
			for range requests {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ok, err := replay.ReserveSLHProof(authorityID,
						subject, jti, compact, expiry)
					if err != nil {
						failed.Add(1)
						return
					}
					if !ok {
						rejected.Add(1)
						return
					}
					accepted.Add(1)
				}()
			}
			wg.Wait()
			if accepted.Load() != 1 || rejected.Load() != requests-1 || failed.Load() != 0 {
				t.Fatalf("replay race: accepted=%d rejected=%d failed=%d",
					accepted.Load(), rejected.Load(), failed.Load())
			}
			entries, err := store.List(slhProofReplayTable)
			if err != nil || len(entries) != 1 || len(entries[0].Value) != 40 ||
				bytes.Contains(entries[0].Value, []byte(compact)) {
				t.Fatalf("replay record is absent or exposes proof: %v", err)
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			closed = true
			reopened, err := New(configuration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			again := reopened.(*DB)
			againReplay, err := NewLocalSLHProofReplayStore(again, driver)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := againReplay.ReserveSLHProof(authorityID,
				subject, jti, compact, expiry)
			if err != nil || ok {
				t.Fatalf("replay was accepted after restart: ok=%v err=%v", ok, err)
			}
			ok, err = againReplay.ReserveSLHProof(authorityID,
				randomSLHReplayField(t), jti, compact, expiry)
			if err != nil || ok {
				t.Fatalf("same jti with another subject accepted: ok=%v err=%v", ok, err)
			}
			ok, err = againReplay.ReserveSLHProof(authorityID,
				subject, randomSLHReplayField(t), compact, expiry)
			if err != nil || !ok {
				t.Fatalf("new identifier was refused: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestSLHProofReplayRejectsMissingOrExpiredState(t *testing.T) {
	var absent *localSLHProofReplayStore
	if ok, err := absent.ReserveSLHProof("authority", "subject", "jti",
		"compact", time.Now().Add(time.Minute)); err == nil || ok {
		t.Fatal("missing database accepted")
	}
	opened, err := New(&Config{
		Type:       "bbolt",
		DataSource: filepath.Join(t.TempDir(), "replay.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := opened.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	store := opened.(*DB)
	if _, err := NewLocalSLHProofReplayStore(store, "postgresql"); err == nil {
		t.Fatal("unqualified SQL replay backend selected")
	}
	if _, err := NewLocalSLHProofReplayStore(store, "badgerv2"); err == nil {
		t.Fatal("mismatched replay driver selected")
	}
	replay, err := NewLocalSLHProofReplayStore(store, "bbolt")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := replay.ReserveSLHProof(randomSLHReplayField(t),
		randomSLHReplayField(t), randomSLHReplayField(t),
		randomSLHReplayField(t), time.Now().Add(-time.Second)); err == nil || ok {
		t.Fatal("expired proof reserved")
	}
}
