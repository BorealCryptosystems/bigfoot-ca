// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func withRealMTCParticipant(t *testing.T, check func(*testing.T, *CA, MTCParticipant, MTCIdentity)) {
	t.Helper()
	withRealMTCParticipantDriver(t, "bbolt", check)
}

func withRealMTCParticipantDriver(t *testing.T, driver string, check func(*testing.T, *CA, MTCParticipant, MTCIdentity)) {
	t.Helper()
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		cfg.DB.Type = driver
		cfg.MTC.ViewStore.Type = driver
		cfg.MTC.Lifecycle.StateStore.Type = driver
		cfg.MTC.Lifecycle.AnchorStore.Type = driver
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, func(t *testing.T, ca *CA, err error, _ *config.Config, _ mtcOptions, _ []net.Listener) {
		require.NoError(t, err)
		participant, err := ca.MTCParticipant()
		require.NoError(t, err)
		id, err := participant.MTCIdentity()
		require.NoError(t, err)
		require.NotEqual(t, uuid.Nil, id.Domain)
		require.NotEqual(t, uuid.Nil, id.Authority)
		check(t, ca, participant, id)
	})
}
