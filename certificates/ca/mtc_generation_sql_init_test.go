// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && !nomysql && !nopgx

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func TestMTCGenerationSQLInitialization(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix, admin, service string }{
		{"postgresql", "BIGFOOT_GENERATION_PG_", "postgres", "mtc_service"},
		{"mysql", "BIGFOOT_GENERATION_MY_", "root@%", "mtc_service@%"},
	} {
		t.Run(engine.name, func(t *testing.T) {
			if os.Getenv(engine.prefix+"STATE_ADMIN") == "" {
				t.Skip("isolated generation databases required")
			}
			var admins, services [2]*db.Config
			for index, role := range []string{"STATE", "ANCHOR"} {
				name := "mtc_" + strings.ToLower(role)
				adminDSN, serviceDSN := os.Getenv(engine.prefix+role+"_ADMIN"), os.Getenv(engine.prefix+role+"_SERVICE")
				require.NotEmpty(t, adminDSN)
				require.NotEmpty(t, serviceDSN)
				require.NoError(t, testutil.CheckFixtureDatabase(t.Context(), engine.name, adminDSN, name))
				require.NoError(t, testutil.SetFixtureServiceLogin(t.Context(), engine.name, adminDSN, engine.service, false))
				admins[index] = &db.Config{Type: engine.name, DataSource: adminDSN, Database: name, SQLOperationTimeout: "300s"}
				services[index] = &db.Config{Type: engine.name, DataSource: serviceDSN, Database: name, SQLOperationTimeout: "300s"}
			}
			t.Cleanup(func() {
				require.NoError(t, testutil.SetFixtureServiceLogin(context.Background(), engine.name, admins[0].DataSource, engine.service, false))
			})
			cfg := mtcFamilyInitConfig(t, engine.name)
			cfg.MTC.LastLogNumber, cfg.MTC.MaxActiveLandmarks = 0, 0
			for _, target := range []struct {
				store **db.Config
				name  string
			}{{&cfg.DB, "mtc_ca"}, {&cfg.MTC.ViewStore, "mtc_view"}} {
				value := *services[0]
				value.Database = target.name
				value.DataSource = strings.ReplaceAll(value.DataSource, "/mtc_state", "/"+target.name)
				*target.store = &value
			}
			duration := &provisioner.Duration{Duration: 300 * time.Second}
			cfg.MTC.Distribution = &config.MTCDistributionConfig{
				Address: "127.0.0.1:9003", ServerName: "localhost", ServerCert: "unused-cert", ServerKey: "unused-key",
				ClientRoot: "unused-root", ReaderCerts: []string{"unused-reader"}, MaxResponseBytes: 64 << 10, MaxConcurrent: 2, MaxActiveLandmarks: 8,
				ReadHeaderTimeout: duration, ReadTimeout: duration, WriteTimeout: duration, IdleTimeout: duration,
			}
			cfg.MTC.Lifecycle = &config.MTCLifecycleConfig{
				TrustMode: "generation", CRLSource: "published", InstancePinFile: "unused-pin", InstancePinDigest: make([]byte, 32),
				StateStore: services[0], AnchorStore: services[1], ClientCert: "unused-cert", ClientKey: "unused-key",
				MaxPolicyBytes: 1 << 20, MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 8,
				MaxTileRequests: 32, MaxProofBytes: 64 << 10, MaxProofHeaderBytes: 16 << 10, MaxReplayRecords: 8,
				MaxCheckpointAge: duration, MaxFutureSkew: &provisioner.Duration{}, MaxProofLifetime: duration, ProofClockSkew: &provisioner.Duration{},
			}
			require.NoError(t, cfg.MTC.ValidateForDatabase(cfg.Address, cfg.DB))
			options := mtcLifecycleOptions{stateStore: services[0], anchorStore: services[1], lockTimeout: 300 * time.Second,
				client: transport.DistributionClient{MaxPolicyBytes: 1 << 20}}
			var handles [2]*db.DB
			for index, role := range []MTCLifecycleSQLStore{MTCLifecycleSQLState, MTCLifecycleSQLAnchor} {
				target, err := MTCLifecycleSQLTargetDigest(t.Context(), cfg, role, admins[index])
				require.NoError(t, err)
				wrong := target
				wrong[0] ^= 1
				require.Error(t, InitializeEmptyMTCLifecycleSQLStore(t.Context(), cfg, role, admins[index], engine.admin, engine.service, wrong))
				require.NoError(t, InitializeEmptyMTCLifecycleSQLStore(t.Context(), cfg, role, admins[index], engine.admin, engine.service, target))
				require.Error(t, InitializeEmptyMTCLifecycleSQLStore(t.Context(), cfg, role, admins[index], engine.admin, engine.service, target), "occupied store cannot be initialized again")
				id, err := MTCSQLDomainID(t.Context(), cfg, string(role), admins[index])
				require.NoError(t, err)
				if index == 0 {
					options.stateDomainID = id
				} else {
					options.anchorDomainID = id
				}
				handles[index], err = db.OpenForRole(admins[index])
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, handles[index].Shutdown()) })
				present, err := nosql.TableExists(handles[index], []byte(truststate.GenerationTableName))
				require.NoError(t, err)
				require.True(t, present)
				legacy, _, err := truststate.ValueRequirement(1 << 20)
				require.NoError(t, err)
				present, err = nosql.TableExists(handles[index], legacy)
				require.NoError(t, err)
				require.False(t, present)
				_, err = handles[index].GetBounded([]byte(truststate.GenerationTableName), []byte("identity"), 32)
				require.True(t, database.IsErrNotFound(err), "initializer must not install a policy")
				require.NoError(t, testutil.GrantFixtureServiceData(t.Context(), engine.name, admins[index].DataSource, admins[index].Database, engine.service))
			}
			now := time.Now().UTC()
			document := truststate.TrustGenerationV1{
				FormatVersion: 1, Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: cfg.AuthorityConfig.AuthorityID,
					CAID: cfg.MTC.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: cfg.MTC.CAPublic, MerkleAlgorithm: "RFC9162-SHA256"},
				PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "c2sp-private", Validation: truststate.GenerationValidation{Mode: "local"},
				LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
				Cosigners: []truststate.GenerationCosigner{
					{ID: cfg.MTC.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: cfg.MTC.CAPublic, Required: true},
					{ID: cfg.MTC.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: cfg.MTC.MirrorPublic, Required: true}},
				MinimumValid: 2, Revocation: "not-required", Mode: certificate.TrustDirectKey, Purpose: x509.ExtKeyUsageServerAuth, Limits: certificate.DefaultLimits(),
			}
			wire, err := truststate.EncodeTrustGenerationV1(document, now, 1<<20)
			require.NoError(t, err)
			state, err := truststate.OpenGenerationForUpdate(t.Context(), handles[0], handles[1], document.Instance, 1<<20)
			require.NoError(t, err)
			prepared, err := state.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: document.Validation}, nil, now)
			require.NoError(t, err)
			_, err = state.ApplyGeneration(t.Context(), prepared, now)
			require.NoError(t, err)
			require.NoError(t, testutil.SetFixtureServiceLogin(t.Context(), engine.name, admins[0].DataSource, engine.service, true))
			for _, inspect := range []bool{true, false} {
				opened, owner, err := openMTCGenerationStores(t.Context(), options, document.Instance, inspect)
				require.NoError(t, err)
				snapshot, err := opened.ReadGeneration(t.Context(), time.Now())
				require.NoError(t, err)
				require.Equal(t, uint64(1), snapshot.Version)
				require.NoError(t, owner.Close())
			}
			invalid := options
			invalid.anchorDomainID = invalid.stateDomainID
			_, _, err = openMTCGenerationStores(t.Context(), invalid, document.Instance, false)
			require.Error(t, err)
		})
	}
}
