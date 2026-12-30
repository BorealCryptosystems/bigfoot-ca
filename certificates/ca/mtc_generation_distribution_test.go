// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/stretchr/testify/require"
)

func TestMTCConfiguredGenerationUpdate(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyConfigurationFixture(t, driver)
			document := prepareMTCFamilyGeneration(t, x, driver)
			origin := x.config.MTC.Distribution.TrustUpdateOrigin
			instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(true),
				WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, instance.Stop()) })
			validator, ok := instance.mtc.family.lifecycle.(*mtcGenerationLifecycleValidator)
			require.True(t, ok)
			before, err := validator.state.ReadGeneration(t.Context(), time.Now())
			require.NoError(t, err)
			listener := x.reserved[2]
			x.reserved = append(x.reserved[:2], x.reserved[3:]...)
			done := make(chan error, 1)
			go func() { done <- instance.mtcDistributionSrv.Serve(listener) }()
			address := origin + "/internal/mtc/trust/state"
			status, body, err := mtcFamilyHTTPRead(x.reader, http.MethodGet, address)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status, string(body))
			var wire truststate.GenerationWireRecord
			require.NoError(t, json.Unmarshal(body, &wire))
			require.Equal(t, document.PolicyVersion, wire.Version)
			require.Equal(t, before.Digest, wire.Digest)
			for _, suffix := range []string{"?", "?x=1", "/extra", "/apply"} {
				status, _, err = mtcFamilyHTTPRead(x.reader, http.MethodGet, address+suffix)
				require.NoError(t, err)
				require.Equal(t, http.StatusNotFound, status)
			}
			status, _, err = mtcFamilyHTTPRead(x.reader, http.MethodPost, address)
			require.NoError(t, err)
			require.Equal(t, http.StatusNotFound, status)
			status, _, err = mtcFamilyHTTPRead(x.unlisted, http.MethodGet, address)
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, status)
			after, err := validator.state.ReadGeneration(t.Context(), time.Now())
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.NoError(t, instance.Stop())
			require.ErrorIs(t, <-done, http.ErrServerClosed)
		})
	}
}

func prepareMTCFamilyGeneration(t *testing.T, x *mtcFamilyConfigurationFixture, driver string) truststate.TrustGenerationV1 {
	t.Helper()
	m := x.config.MTC
	duration := &provisioner.Duration{Duration: 300 * time.Second}
	m.Lifecycle = &config.MTCLifecycleConfig{
		ClientCert: m.GuardClientCert, ClientKey: m.GuardClientKey,
		StateStore:     &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "state")},
		AnchorStore:    &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "anchor")},
		MaxPolicyBytes: 1 << 20, MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 8,
		MaxTileRequests: 32, MaxProofBytes: 64 << 10, MaxProofHeaderBytes: 16 << 10, MaxReplayRecords: 8,
		MaxCheckpointAge: duration, MaxFutureSkew: &provisioner.Duration{}, MaxProofLifetime: duration, ProofClockSkew: &provisioner.Duration{},
	}
	origin := "https://" + m.Distribution.Address
	m.Distribution.TrustUpdateOrigin = origin
	return configureGenerationLifecycle(t, x.config, func(d *truststate.TrustGenerationV1) {
		d.Validation = truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"}
	})
}
