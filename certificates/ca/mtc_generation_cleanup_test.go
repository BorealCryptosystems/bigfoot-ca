// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCGenerationStartupFailureClosesStores(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		runConfiguredMTCServiceCaseWithStopHook(t, nil, func(cfg *config.Config) {
			_, port, err := net.SplitHostPort(cfg.MTC.Distribution.Address)
			require.NoError(t, err)
			origin := "https://" + net.JoinHostPort(cfg.MTC.Distribution.ServerName, port)
			cfg.MTC.Distribution.TrustUpdateOrigin = origin
			configureGenerationLifecycle(t, cfg, func(d *truststate.TrustGenerationV1) {
				d.Validation = truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"}
			})
			// The loopback origin is syntactically valid but absent from the SAN.
			// Refusal must occur after opening the real generation stores.
			cfg.MTC.Distribution.TrustUpdateOrigin = "https://127.0.0.2:" + port
		}, func(t *testing.T, instance *CA, err error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
			require.ErrorIs(t, err, errMTCServices)
			require.Nil(t, instance)
			checkMTCGenerationStoresReopen(t, cfg)
		}, nil)
	})
	t.Run("family", func(t *testing.T) {
		x := newMTCFamilyConfigurationFixture(t, "bbolt")
		prepareMTCFamilyGeneration(t, x, "bbolt")
		_, port, err := net.SplitHostPort(x.config.MTC.Distribution.Address)
		require.NoError(t, err)
		x.config.MTC.Distribution.TrustUpdateOrigin = "https://127.0.0.2:" + port
		instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(true),
			WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
		require.ErrorIs(t, err, errMTCServices)
		require.Nil(t, instance)
		checkMTCGenerationStoresReopen(t, x.config)
	})
}

func checkMTCGenerationStoresReopen(t *testing.T, cfg *config.Config) {
	t.Helper()
	for _, source := range []*db.Config{cfg.MTC.Lifecycle.StateStore, cfg.MTC.Lifecycle.AnchorStore} {
		owner, err := db.OpenExistingForRole(source, database.FileOptions{
			ExistingOnly: true,
			ReadOnly:     true,
			LockTimeout:  300 * time.Second,
		})
		require.NoError(t, err, "failed startup retained a generation store lock")
		require.NoError(t, owner.Shutdown())
	}
}
