// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Each interruption uses a distinct empty database on the disposable,
// TLS-only network. No DSN, password or server address is accepted from
// the environment. The harness destroys the tmpfs servers after the run.
func interruptionSQL(t *testing.T, dir string) *db.Config {
	t.Helper()
	mode := os.Getenv("BIGFOOT_RA_CRASH_ENGINE")
	if mode == "" {
		return nil
	}
	if os.Getenv("BIGFOOT_RA_TEST_DISPOSABLE_SQL") != "1" {
		t.Fatal("missing isolated SQL fixture")
	}
	nameHash := sha256.Sum256([]byte(dir))
	name := "ra_cut_" + hex.EncodeToString(nameHash[:12])
	password := func(engine string) string {
		raw, e := os.ReadFile("/run/ra/" + engine + "-root-pass")
		if e != nil {
			t.Fatal("missing ephemeral SQL credential")
		}
		text := strings.TrimSpace(string(raw))
		if _, e = hex.DecodeString(text); e != nil || len(text) != 48 {
			t.Fatal("invalid ephemeral SQL credential")
		}
		return text
	}
	cfg := &db.Config{Type: mode, Database: name, SQLOperationTimeout: "15s"}
	switch mode {
	case "postgresql":
		cfg.DataSource = fmt.Sprintf("postgres://postgres:%s@pg:5432/%s?sslmode=verify-full&sslrootcert=/run/ra/pg-cert.pem", password("pg"), name)
	case "mysql":
		cfg.DataSource = fmt.Sprintf("root:%s@tcp(mysql:3306)/%s?tls=true&parseTime=true", password("mysql"), name)
	default:
		t.Fatal("unsupported interruption test backend")
	}
	if os.Getenv("BIGFOOT_RA_INTERRUPTION_CHILD") == "yes" {
		driver, e := nosql.New(cfg.Type, cfg.DataSource, nosql.WithDatabase(name))
		if e != nil {
			t.Fatalf("create disposable interruption schema (%T)", e)
		}
		defer func() {
			if driver.Close() != nil {
				t.Error("close interruption schema")
			}
		}()
		for _, bucket := range append(db.AuthorityTableNames(), table) {
			if e = driver.CreateTable(bucket); e != nil {
				t.Fatalf("create interruption table (%T)", e)
			}
		}
	}
	return cfg
}

func (s *interruptionStore) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return s.DB.(interface {
		GetBounded([]byte, []byte, int) ([]byte, error)
	}).GetBounded(bucket, key, limit)
}

// Keep the real store's ownership capability visible through the interruption
// observer. This wrapper observes native commits; it does not own another store.
func (s *interruptionStore) TransactionScope() database.TransactionScope {
	if s == nil {
		return database.UnavailableTransactions
	}
	return database.ScopeOf(s.DB)
}

func (s *interruptionStore) commit(tx *database.Tx) error {
	if timed, ok := s.DB.(interface{ UpdateWithClock(*database.Tx) error }); ok {
		return timed.UpdateWithClock(tx)
	}
	return s.DB.Update(tx)
}

// The same before/after checks intercept native SQL transactions and
// explicitly clocked bbolt transactions, never a simulated commit.
func (s *interruptionStore) Update(tx *database.Tx) error { return s.UpdateWithClock(tx) }

// Hold the first compared SQL row from another session. The clock assertion
// must run after this lock is released. bbolt evaluates the same predicate
// inside its local write transaction after a deliberately delayed handoff.
func blockUntilRelease(t *testing.T, cfg *db.Config, release time.Time) {
	t.Helper()
	if cfg.Type == "bbolt" {
		time.Sleep(time.Until(release))
		return
	}
	lock, err := testutil.HoldFixtureRecord(t.Context(), cfg.Type, cfg.DataSource,
		"bigfoot_authority_role_v1", roleKey, []byte("active"))
	if err != nil {
		t.Fatalf("cannot hold real storage contention fixture (%T)", err)
	}
	t.Cleanup(func() {
		if err := lock.Close(); err != nil {
			t.Errorf("close storage contention fixture (%T)", err)
		}
	})
	if !time.Now().Before(release) {
		t.Fatal("cannot prove live contention before lock release")
	}
	go func() {
		time.Sleep(time.Until(release))
		if err := lock.Close(); err != nil {
			os.Exit(92)
		}
	}()
}
