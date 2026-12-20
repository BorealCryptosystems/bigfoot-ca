// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql/database"
)

// Each configured target must be an empty, isolated database with the runtime
// account excluded before this test starts. No SQL service is started by Go.
func TestMTCSQLInitializationAndFencedAppendOnRealSQL(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		initDSN := os.Getenv(backend.prefix + "INIT_DSN")
		if initDSN == "" {
			t.Run(backend.name, func(t *testing.T) {
				t.Skip("isolated SQL initializer is not configured")
			})
			continue
		}
		t.Run(backend.name, func(t *testing.T) {
			readRequired := func(suffix string) string {
				t.Helper()
				value := os.Getenv(backend.prefix + suffix)
				if value == "" {
					t.Fatalf("missing SQL test configuration %s", suffix)
				}
				return value
			}
			databaseName := readRequired("DATABASE")
			viewDatabase := readRequired("VIEW_DATABASE")
			if databaseName == viewDatabase {
				t.Fatal("authority and signing view share a SQL database")
			}
			initConfig := &db.Config{
				Type: backend.name, DataSource: initDSN,
				Database: databaseName, SQLOperationTimeout: "15s",
			}
			cfg := configuredMTCRoleTestConfig(t)
			cfg.Address = "127.0.0.1:9000"
			cfg.MTC.SigningKey = "test-signing-key"
			cfg.MTC.GuardURL = "https://127.0.0.1:9001"
			cfg.MTC.MirrorURL = "https://127.0.0.1:9002"
			cfg.MTC.TransportRoot = "test-transport-root"
			cfg.MTC.GuardClientCert = "test-guard-cert"
			cfg.MTC.GuardClientKey = "test-guard-key"
			cfg.MTC.MirrorClientCert = "test-mirror-cert"
			cfg.MTC.MirrorClientKey = "test-mirror-key"
			cfg.MTC.MaxEntries = 8
			cfg.MTC.MaxBatch = 2
			cfg.MTC.MaxOutstanding = 2
			cfg.MTC.CompletionPageSize = 2
			cfg.MTC.TransportMaxRequestBytes = 256 << 10
			cfg.MTC.TransportMaxResponseBytes = 256 << 10
			oneSecond := &provisioner.Duration{Duration: time.Second}
			cfg.MTC.CheckpointInterval = oneSecond
			cfg.MTC.LandmarkCadence = oneSecond
			cfg.MTC.LandmarkInterval = oneSecond
			cfg.MTC.MaxLifetime = &provisioner.Duration{Duration: time.Hour}
			cfg.MTC.CompletionInterval = oneSecond
			cfg.MTC.TransportTimeout = oneSecond
			cfg.DB = &db.Config{
				Type: backend.name, DataSource: readRequired("RUNTIME_DSN"),
				Database: databaseName, SQLOperationTimeout: "15s",
			}
			cfg.MTC.ViewStore = &db.Config{
				Type: backend.name, DataSource: readRequired("VIEW_RUNTIME_DSN"),
				Database: viewDatabase, SQLOperationTimeout: "15s",
			}
			viewInitConfig := &db.Config{
				Type: backend.name, DataSource: readRequired("VIEW_DSN"),
				Database: viewDatabase, SQLOperationTimeout: "15s",
			}
			stateInitConfig := &db.Config{
				Type: backend.name, DataSource: readRequired("STATE_DSN"),
				Database:            readRequired("STATE_DATABASE"),
				SQLOperationTimeout: "15s",
			}
			anchorInitConfig := &db.Config{
				Type: backend.name, DataSource: readRequired("ANCHOR_DSN"),
				Database:            readRequired("ANCHOR_DATABASE"),
				SQLOperationTimeout: "15s",
			}
			cfg.MTC.Distribution = &config.MTCDistributionConfig{
				Address: "127.0.0.1:9003", ServerName: "localhost",
				ServerCert: "test-server-cert", ServerKey: "test-server-key",
				ClientRoot: "test-client-root", ReaderCerts: []string{"test-reader"},
				MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
				MaxActiveLandmarks: 8,
				ReadHeaderTimeout:  oneSecond, ReadTimeout: oneSecond,
				WriteTimeout: oneSecond, IdleTimeout: oneSecond,
			}
			cfg.MTC.Lifecycle = &config.MTCLifecycleConfig{
				ClientCert: "test-client-cert", ClientKey: "test-client-key",
				StateStore: &db.Config{
					Type: backend.name, DataSource: readRequired("STATE_RUNTIME_DSN"),
					Database: stateInitConfig.Database, SQLOperationTimeout: "15s",
				},
				AnchorStore: &db.Config{
					Type: backend.name, DataSource: readRequired("ANCHOR_RUNTIME_DSN"),
					Database: anchorInitConfig.Database, SQLOperationTimeout: "15s",
				},
				PolicyDigest: make([]byte, sha256.Size), MaxPolicyBytes: 64 << 10,
				MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10,
				MaxActiveLandmarks: 8, MaxTileRequests: 32,
				MaxProofBytes: 64 << 10, MaxProofHeaderBytes: 16 << 10,
				MaxReplayRecords: 8,
				MaxCheckpointAge: &provisioner.Duration{Duration: time.Hour},
				MaxFutureSkew:    &provisioner.Duration{},
				MaxProofLifetime: oneSecond,
				ProofClockSkew:   &provisioner.Duration{},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			target, err := SQLAuthorityTargetDigest(ctx, initConfig)
			if err != nil {
				t.Fatalf("inspect empty SQL authority target: %v", err)
			}
			stateTarget, err := MTCLifecycleSQLTargetDigest(ctx, cfg,
				MTCLifecycleSQLState, stateInitConfig)
			if err != nil {
				t.Fatalf("inspect MTC SQL lifecycle state: %v", err)
			}
			anchorTarget, err := MTCLifecycleSQLTargetDigest(ctx, cfg,
				MTCLifecycleSQLAnchor, anchorInitConfig)
			if err != nil {
				t.Fatalf("inspect MTC SQL lifecycle anchor: %v", err)
			}
			viewTarget, err := MTCSQLViewTargetDigest(ctx, cfg, viewInitConfig)
			if err != nil {
				t.Fatalf("inspect empty SQL signing view target: %v", err)
			}
			if err := InitializeEmptyMTCLifecycleSQLStore(ctx, cfg,
				MTCLifecycleSQLState, stateInitConfig,
				readRequired("INIT_PRINCIPAL"), readRequired("SERVICE_PRINCIPAL"),
				stateTarget); err != nil {
				t.Fatalf("initialize MTC SQL lifecycle state: %v", err)
			}
			if err := InitializeEmptyMTCLifecycleSQLStore(ctx, cfg,
				MTCLifecycleSQLAnchor, anchorInitConfig,
				readRequired("INIT_PRINCIPAL"), readRequired("SERVICE_PRINCIPAL"),
				anchorTarget); err != nil {
				t.Fatalf("initialize MTC SQL lifecycle anchor: %v", err)
			}
			stateID, err := MTCSQLDomainID(ctx, cfg,
				string(MTCLifecycleSQLState), stateInitConfig)
			if err != nil {
				t.Fatalf("read MTC SQL lifecycle state identity: %v", err)
			}
			anchorID, err := MTCSQLDomainID(ctx, cfg,
				string(MTCLifecycleSQLAnchor), anchorInitConfig)
			if err != nil {
				t.Fatalf("read MTC SQL lifecycle anchor identity: %v", err)
			}
			trustTable, _, err := truststate.ValueRequirement(
				cfg.MTC.Lifecycle.MaxPolicyBytes)
			if err != nil {
				t.Fatal(err)
			}
			for _, trustConfig := range []*db.Config{
				stateInitConfig, anchorInitConfig,
			} {
				trustStore, err := db.OpenForRole(trustConfig)
				if err != nil {
					t.Fatal(err)
				}
				entries, readErr := trustStore.ListPage(trustTable, nil, 1, 1)
				closeErr := trustStore.Shutdown()
				if readErr != nil || closeErr != nil || len(entries) != 0 {
					t.Fatalf("MTC SQL lifecycle trust table is not empty: %v %v",
						readErr, closeErr)
				}
			}
			if err := InitializeEmptyMTCSQLView(ctx, cfg, viewInitConfig,
				readRequired("INIT_PRINCIPAL"), readRequired("SERVICE_PRINCIPAL"),
				viewTarget, [][sha256.Size]byte{target, stateTarget,
					anchorTarget}); err != nil {
				t.Fatalf("initialize MTC SQL signing view: %v", err)
			}
			viewID, err := MTCSQLDomainID(ctx, cfg, "view", viewInitConfig)
			if err != nil {
				t.Fatalf("read MTC SQL signing view identity: %v", err)
			}
			viewStore, err := db.OpenForRole(viewInitConfig)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := viewStore.Shutdown(); err != nil {
					t.Errorf("close SQL signing view: %v", err)
				}
			})
			origin, err := certificate.LogOrigin(cfg.MTC.CAID,
				cfg.MTC.LogNumber)
			if err != nil {
				t.Fatal(err)
			}
			if err := cosign.EmptyNoSQLViewReady(viewStore, origin); err != nil {
				t.Fatalf("MTC SQL signing view genesis was not published: %v", err)
			}
			storedViewID, err := readMTCSQLDomainID(viewStore)
			if err != nil || storedViewID != viewID {
				t.Fatalf("MTC SQL signing view domain is inconsistent: %v", err)
			}
			if _, err := viewStore.GetBounded(emptySQLInitTable,
				mtcSQLDomainIDKey, sha256.Size); !database.IsErrNotFound(err) {
				t.Fatalf("domain identity was written to the pending marker table: %v", err)
			}
			if err := viewStore.Set(mtcSQLDomainIDTable,
				[]byte("unexpected"), []byte("extra")); err != nil {
				t.Fatal(err)
			}
			if _, err := readMTCSQLDomainID(viewStore); err == nil {
				t.Fatal("MTC SQL signing view accepted an extra domain identity record")
			}
			if err := viewStore.Del(mtcSQLDomainIDTable,
				[]byte("unexpected")); err != nil {
				t.Fatal(err)
			}
			if err := viewStore.Set(emptySQLInitTable,
				[]byte("unexpected"), []byte("pending")); err != nil {
				t.Fatal(err)
			}
			if _, err := readMTCSQLDomainID(viewStore); err == nil {
				t.Fatal("MTC SQL signing view accepted a pending initialization marker")
			}
			if err := viewStore.Del(emptySQLInitTable,
				[]byte("unexpected")); err != nil {
				t.Fatal(err)
			}
			if err := InitializeEmptySQLAuthority(ctx, cfg, initConfig,
				readRequired("INIT_PRINCIPAL"), readRequired("SERVICE_PRINCIPAL"),
				target, MTCSQLDomainIDs{
					View: viewID, State: stateID, Anchor: anchorID,
				}); err != nil {
				t.Fatalf("initialize MTC SQL authority: %v", err)
			}
			store, err := db.OpenForRole(initConfig)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Errorf("close SQL authority: %v", err)
				}
			})
			if err := acmeNoSQL.CheckOrderV3Marker(store); err != nil {
				t.Fatalf("ACME v3 marker was not published: %v", err)
			}
			roleWire, err := store.GetBounded(authorityRoleTable,
				authorityRoleKey, 4096)
			if err != nil {
				t.Fatal(err)
			}
			var role authorityRoleRecord
			if err := json.Unmarshal(roleWire, &role); err != nil ||
				role.Version != 3 || role.Role != string(mtcAuthorityRole) ||
				!bytes.Equal(role.ViewDomainID, viewID[:]) ||
				!bytes.Equal(role.LifecycleStateDomainID, stateID[:]) ||
				!bytes.Equal(role.LifecycleAnchorDomainID, anchorID[:]) {
				t.Fatalf("MTC SQL authority role was not published: %v", err)
			}
			genesis, err := ledger.InitialNoSQLJournalState(origin)
			if err != nil {
				t.Fatal(err)
			}
			storedGenesis, err := store.GetBounded(ledger.NoSQLJournalTable(),
				ledger.NoSQLJournalStateKey(), len(genesis))
			if err != nil || !bytes.Equal(storedGenesis, genesis) {
				t.Fatalf("MTC SQL journal genesis was not published: %v", err)
			}
			if _, err := store.GetBounded(emptySQLInitTable,
				emptySQLInitKey, sha256.Size); !database.IsErrNotFound(err) {
				t.Fatalf("pending SQL initialization marker remains: %v", err)
			}
			activateRealSQLService(t, ctx, backend.name, initConfig,
				[]*db.Config{initConfig, viewInitConfig,
					stateInitConfig, anchorInitConfig})
			if err := preflightMTCSQLDomains(ctx, cfg, MTCSQLDomainIDs{
				View: viewID, State: stateID, Anchor: anchorID,
			}); err != nil {
				t.Fatalf("preflight MTC SQL domains with service principal: %v", err)
			}
			serviceStore, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatalf("open MTC SQL authority as service principal: %v", err)
			}
			t.Cleanup(func() {
				if err := serviceStore.Shutdown(); err != nil {
					t.Errorf("close MTC SQL service store: %v", err)
				}
			})
			if err := activateSQLMTCOwner(serviceStore, cfg, &options{}); err != nil {
				t.Fatalf("activate MTC SQL owner: %v", err)
			}
			if err := serviceStore.EnableSQLMTCContinuity(origin,
				authorityRoleTable, authoritySQLContinuityKey); err != nil {
				t.Fatalf("verify MTC SQL continuity: %v", err)
			}
			journal, err := ledger.OpenNoSQLJournal(serviceStore, origin,
				cfg.MTC.MaxEntries, 4096, 4096)
			if err != nil {
				t.Fatalf("open MTC SQL journal: %v", err)
			}
			journalHead, err := journal.State()
			if err != nil || journalHead.Size != 0 {
				t.Fatalf("MTC SQL journal did not open at genesis: %v", err)
			}
			subjectPublic, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			subjectSPKI, err := x509.MarshalPKIXPublicKey(subjectPublic)
			if err != nil {
				t.Fatal(err)
			}
			entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
				NotBefore:   time.Now().Add(-time.Minute),
				NotAfter:    time.Now().Add(time.Hour),
				DNSNames:    []string{"sql-test.example"},
				KeyUsage:    x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, subjectSPKI, cfg.MTC.CAID, cfg.MTC.LogNumber, 0,
				certificate.DefaultLimits())
			if err != nil {
				t.Fatalf("build MTC SQL log entry: %v", err)
			}
			effects, err := serviceStore.NewMTCSQLEffectClaimer(authorityRoleTable)
			if err != nil {
				t.Fatalf("open MTC SQL effect claimer: %v", err)
			}
			requestID := sha256.Sum256([]byte("isolated SQL journal issuance"))
			claim, err := ledger.AppendEffectClaim(effects.Generation(),
				requestID, 0, entry, tbs)
			if err != nil {
				t.Fatal(err)
			}
			if err := effects.Claim(claim); err != nil {
				t.Fatalf("reserve MTC SQL append: %v", err)
			}
			index, err := journal.AppendFencedIssuance(effects, claim,
				requestID, 0, entry, tbs)
			if err != nil || index != 0 {
				t.Fatalf("append MTC SQL entry: index %d, error %v", index, err)
			}
			storedIndex, storedEntry, storedTBS, found, err :=
				journal.LookupIssuance(requestID, 4096, 4096)
			if err != nil || !found || storedIndex != 0 ||
				!bytes.Equal(storedEntry, entry) || !bytes.Equal(storedTBS, tbs) {
				t.Fatalf("MTC SQL append is not durable: %v", err)
			}
			result, err := json.Marshal(struct {
				Version       int               `json:"version"`
				Status        string            `json:"status"`
				Index         uint64            `json:"index"`
				EntryDigest   [sha256.Size]byte `json:"entryDigest"`
				PayloadDigest [sha256.Size]byte `json:"payloadDigest"`
			}{
				Version: 2, Status: "appended", Index: 0,
				EntryDigest:   sha256.Sum256(entry),
				PayloadDigest: sha256.Sum256(tbs),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := effects.Complete(claim, result); err != nil {
				t.Fatalf("confirm MTC SQL append effect: %v", err)
			}
			if _, err := journal.AppendFencedIssuance(effects, claim,
				requestID, 0, entry, tbs); err == nil {
				t.Fatal("completed MTC SQL append claim was replayed")
			}
			journalHead, err = journal.State()
			if err != nil || journalHead.Size != 1 {
				t.Fatalf("MTC SQL journal head did not advance: %v", err)
			}
			published, err := journal.Published()
			if err != nil || published.Size != 0 {
				t.Fatalf("unconfirmed MTC SQL entry became public: %v", err)
			}
		})
	}
}

func activateRealSQLService(t *testing.T, ctx context.Context,
	backend string, authority *db.Config, targets []*db.Config,
) {
	t.Helper()
	if len(targets) != 4 || authority == nil {
		t.Fatal("MTC SQL service activation targets are incomplete")
	}
	if backend == "postgresql" &&
		os.Getenv("BIGFOOT_MTC_SQL_TEST_POSTGRES_SERVICE_PRINCIPAL") != "mtc_service" ||
		backend == "mysql" &&
			os.Getenv("BIGFOOT_MTC_SQL_TEST_MYSQL_SERVICE_PRINCIPAL") != "mtc_service@%" {
		t.Fatal("isolated SQL service principal differs from the test role")
	}
	for _, target := range targets {
		if target == nil || len(target.Database) == 0 ||
			len(target.Database) > 63 {
			t.Fatal("invalid isolated SQL test database name")
		}
		for _, char := range target.Database {
			if char < 'a' || char > 'z' {
				if char < '0' || char > '9' {
					if char != '_' {
						t.Fatal("invalid isolated SQL test database name")
					}
				}
			}
		}
	}
	open := func(config *db.Config) *sql.DB {
		t.Helper()
		engine := "pgx"
		if backend == "mysql" {
			engine = "mysql"
		}
		connection, err := sql.Open(engine, config.DataSource)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		return connection
	}
	admin := open(authority)
	switch backend {
	case "postgresql":
		if _, err := admin.ExecContext(ctx,
			"ALTER ROLE mtc_service LOGIN"); err != nil {
			t.Fatalf("enable isolated PostgreSQL service role: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(cleanupCtx,
				"ALTER ROLE mtc_service NOLOGIN"); err != nil {
				t.Errorf("disable isolated PostgreSQL service role: %v", err)
			}
		})
		for _, target := range targets {
			if _, err := admin.ExecContext(ctx,
				fmt.Sprintf("GRANT CONNECT ON DATABASE \"%s\" TO mtc_service",
					target.Database)); err != nil {
				t.Fatalf("grant PostgreSQL database access: %v", err)
			}
			connection := open(target)
			for _, statement := range []string{
				"GRANT USAGE ON SCHEMA public TO mtc_service",
				"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO mtc_service",
			} {
				if _, err := connection.ExecContext(ctx, statement); err != nil {
					t.Fatalf("grant PostgreSQL table access: %v", err)
				}
			}
		}
	case "mysql":
		if _, err := admin.ExecContext(ctx,
			"ALTER USER 'mtc_service'@'%' ACCOUNT UNLOCK"); err != nil {
			t.Fatalf("enable isolated MySQL service account: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(cleanupCtx,
				"ALTER USER 'mtc_service'@'%' ACCOUNT LOCK"); err != nil {
				t.Errorf("disable isolated MySQL service account: %v", err)
			}
		})
		for _, target := range targets {
			statement := fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON `%s`.* TO 'mtc_service'@'%%'",
				target.Database)
			if _, err := admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("grant MySQL table access: %v", err)
			}
		}
	default:
		t.Fatal("unsupported SQL service activation backend")
	}
}
