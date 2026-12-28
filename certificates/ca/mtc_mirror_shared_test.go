// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCMirrorChangeSharedStores(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("isolated MTC SQL integration databases are not configured")
			}
			binary := os.Getenv("BIGFOOT_CA_BIN")
			require.NotEmpty(t, binary)
			runConfiguredMTCServiceCase(t, func(t *testing.T, cfg *config.Config) {
				prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
			}, func(cfg *config.Config) {
				configureMTCMirrorPolicyFixture(t, cfg)
			}, func(t *testing.T, ca *CA, startupErr error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
				require.NoError(t, startupErr)
				participant, err := ca.MTCParticipant()
				require.NoError(t, err)
				original, err := participant.MTCIdentity()
				require.NoError(t, err)
				require.NoError(t, ca.Stop())
				before := snapshotMTCJournal(t, cfg)
				next := copyMTCMirrorConfig(cfg)
				key, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				next.MTC.MirrorID = []byte{3}
				next.MTC.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
				wire, err := os.ReadFile(cfg.MTC.Lifecycle.PolicyFile)
				require.NoError(t, err)
				policy, _, err := transport.DecodeGenericTrustPolicyV1(wire, time.Now(), cfg.MTC.Lifecycle.MaxPolicyBytes)
				require.NoError(t, err)
				policy.PolicyVersion++
				policy.Cosigners[1].ID = next.MTC.MirrorID
				policy.Cosigners[1].Public = next.MTC.MirrorPublic
				writeMTCMirrorPolicyFixture(t, next, policy)
				dir := ratest.Directory(t)
				oldFile, nextFile, noteFile := filepath.Join(dir, "old.json"), filepath.Join(dir, "next.json"), filepath.Join(dir, "empty.note")
				require.NoError(t, cfg.Save(oldFile))
				require.NoError(t, next.Save(nextFile))
				require.NoError(t, os.WriteFile(noteFile, nil, 0600))
				output := mtcMirrorCommandOutput(t, binary, "mtc", "change-mirror", oldFile, nextFile, noteFile)
				var result MTCMirrorChange
				require.NoError(t, json.Unmarshal(output, &result))
				require.Equal(t, original.Domain, result.Journal.Domain)
				require.Equal(t, before, snapshotMTCJournal(t, next))
				_, err = ChangeMTCMirror(t.Context(), cfg, next, nil)
				require.Error(t, err, "the previous role cannot replay a completed change")
				reopened, err := New(next, WithTLSConfig(ca.opts.tlsConfig))
				require.NoError(t, err)
				defer func() { require.NoError(t, reopened.Stop()) }()
				current, err := reopened.MTCParticipant()
				require.NoError(t, err)
				id, err := current.MTCIdentity()
				require.NoError(t, err)
				require.Equal(t, original.Authority, id.Authority)
				require.Equal(t, original.Domain, id.Domain)
				require.Equal(t, original.Origin, id.Origin)
				require.Equal(t, next.MTC.MirrorID, id.MirrorID)
			})
		})
	}
}
