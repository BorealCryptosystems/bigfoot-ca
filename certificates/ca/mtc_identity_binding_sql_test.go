// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMTCIdentityBindingSharedStores(t *testing.T) {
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
			require.NotEmpty(t, binary, "the shared-store integration requires the real maintenance executable")
			runConfiguredMTCServiceCase(t, func(t *testing.T, cfg *config.Config) {
				prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
			}, func(cfg *config.Config) {
				cfg.CRL = &config.CRLConfig{
					Enabled:       true,
					CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
				}
			}, func(t *testing.T, ca *CA, startupErr error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
				require.NoError(t, startupErr)
				require.NoError(t, ca.Stop())
				before := snapshotMTCJournal(t, cfg)
				previous := legacyMTCIdentityFixture(t, cfg)
				_, err := BindLegacyMTCIdentity(t.Context(), cfg, uuid.New())
				require.Error(t, err)
				checkUnboundMTCRole(t, cfg, previous)
				path := filepath.Join(ratest.Directory(t), "ca.json")
				require.NoError(t, cfg.Save(path))
				cmd := exec.CommandContext(t.Context(), binary, "mtc", "bind-identity", path, cfg.AuthorityConfig.AuthorityID)
				output, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", output)
				var result MTCIdentityBinding
				require.NoError(t, json.Unmarshal(output, &result))
				_, err = BindLegacyMTCIdentity(t.Context(), cfg, uuid.MustParse(cfg.AuthorityConfig.AuthorityID))
				require.Error(t, err, "an existing binding cannot be replaced")
				require.Equal(t, before, snapshotMTCJournal(t, cfg))
				reopened, err := New(cfg, WithTLSConfig(ca.opts.tlsConfig))
				require.NoError(t, err)
				defer func() { require.NoError(t, reopened.Stop()) }()
				participant, err := reopened.MTCParticipant()
				require.NoError(t, err)
				observed, err := participant.MTCIdentity()
				require.NoError(t, err)
				require.Equal(t, result.Authority, observed.Authority)
				require.Equal(t, result.Journal.Domain, observed.Domain)
				require.Equal(t, result.Journal.Origin, observed.Origin)
			})
		})
	}
}
