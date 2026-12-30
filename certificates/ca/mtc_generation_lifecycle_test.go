// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/stretchr/testify/require"
)

func configureGenerationLifecycle(t *testing.T, cfg *config.Config, changes ...func(*truststate.TrustGenerationV1)) truststate.TrustGenerationV1 {
	t.Helper()
	return configureGenerationLifecycleStores(t, cfg, nil, changes...)
}

func configureGenerationLifecycleStores(t *testing.T, cfg *config.Config, prepare func(), changes ...func(*truststate.TrustGenerationV1)) truststate.TrustGenerationV1 {
	t.Helper()
	lifecycle := cfg.MTC.Lifecycle
	now := time.Now().UTC()
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{
			FormatVersion: 1, AuthorityID: cfg.AuthorityConfig.AuthorityID,
			CAID: cfg.MTC.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: cfg.MTC.CAPublic,
			MerkleAlgorithm: "RFC9162-SHA256",
		},
		PolicyVersion: 7, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "c2sp-private",
		Validation: truststate.GenerationValidation{Mode: "local"},
		LogRange:   truststate.GenerationLogRange{First: 1, Last: max(1, cfg.MTC.LastLogNumber)},
		Cosigners: []truststate.GenerationCosigner{
			{ID: cfg.MTC.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: cfg.MTC.CAPublic, Required: true},
			{ID: cfg.MTC.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: cfg.MTC.MirrorPublic, Required: true},
		},
		MinimumValid: 2, Revocation: "not-required", Mode: certificate.TrustDirectKey,
		Purpose: x509.ExtKeyUsageServerAuth, Limits: certificate.DefaultLimits(),
	}
	pin, err := truststate.EncodeTrustInstancePin(document.Instance)
	require.NoError(t, err)
	lifecycle.TrustMode = "generation"
	lifecycle.CRLSource = "published"
	lifecycle.InstancePinFile = filepath.Join(t.TempDir(), "instance.json")
	require.NoError(t, os.WriteFile(lifecycle.InstancePinFile, pin, 0600))
	digest := sha256.Sum256(pin)
	lifecycle.InstancePinDigest = digest[:]
	lifecycle.PolicyFile, lifecycle.PolicyDigest = "", nil
	for _, change := range changes {
		change(&document)
	}
	payload, err := truststate.EncodeTrustGenerationV1(document, now, lifecycle.MaxPolicyBytes)
	require.NoError(t, err)
	if prepare != nil {
		prepare()
	}
	stateOwner, err := db.OpenForRole(lifecycle.StateStore)
	require.NoError(t, err)
	anchorOwner, err := db.OpenForRole(lifecycle.AnchorStore)
	require.NoError(t, err)
	files, err := truststate.OpenGenerationForUpdate(t.Context(), stateOwner, anchorOwner, document.Instance, lifecycle.MaxPolicyBytes)
	require.NoError(t, err)
	approval := truststate.TrustTransitionApproval{PolicyVersion: 7, Digest: sha256.Sum256(payload), Validation: document.Validation}
	var prepared *truststate.PreparedGeneration
	if document.Validation.Mode == "delegated" {
		identity, loadErr := loadMTCClientIdentity(cfg.MTC.Distribution.ServerCert, cfg.MTC.Distribution.ServerKey, []byte("password"))
		require.NoError(t, loadErr)
		approval.ServiceSPKI = sha256.Sum256(identity.Leaf.RawSubjectPublicKeyInfo)
		prepared, err = files.PrepareGenerationForPublication(t.Context(), payload, approval, nil, identity.Certificate[0], now)
	} else {
		prepared, err = files.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	}
	require.NoError(t, err)
	_, err = files.ApplyGeneration(t.Context(), prepared, now)
	require.NoError(t, err)
	require.NoError(t, anchorOwner.Shutdown())
	require.NoError(t, stateOwner.Shutdown())
	cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute}}
	return document
}

func TestMTCGenerationLifecycleRealServices(t *testing.T) {
	var document truststate.TrustGenerationV1
	runConfiguredMTCServiceCaseWithStopHook(t, nil, func(cfg *config.Config) {
		document = configureGenerationLifecycle(t, cfg)
	}, nil, func(t *testing.T, cfg *config.Config, identity tls.Certificate, standalone []byte) {
		lifecycle := cfg.MTC.Lifecycle
		files, err := truststate.OpenGenerationFilesForUpdate(t.Context(), lifecycle.StateStore.DataSource,
			lifecycle.AnchorStore.DataSource, document.Instance, lifecycle.MaxPolicyBytes, time.Second)
		require.NoError(t, err)
		snapshot, err := files.ReadGeneration(t.Context(), time.Now().UTC())
		require.NoError(t, err)
		require.Equal(t, uint64(7), snapshot.Version, "startup must not install another document")
		// Remove the operational mirror from the reader policy, without
		// changing the actual mirror or any already published proof.
		document.PolicyVersion++
		document.Cosigners = document.Cosigners[:1]
		document.MinimumValid = 1
		payload, err := truststate.EncodeTrustGenerationV1(document, time.Now().UTC(), lifecycle.MaxPolicyBytes)
		require.NoError(t, err)
		prepared, err := files.PrepareLocalGeneration(t.Context(), payload,
			truststate.TrustTransitionApproval{PolicyVersion: 8, Digest: sha256.Sum256(payload), Validation: document.Validation}, nil, time.Now().UTC())
		require.NoError(t, err)
		_, err = files.ApplyGeneration(t.Context(), prepared, time.Now().UTC())
		require.NoError(t, err)
		require.NoError(t, files.Close())
		reopened, err := New(cfg, WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity}}))
		require.NoError(t, err, "reader policy must not disable historical services")
		defer func() { require.NoError(t, reopened.Stop()) }()
		_, err = reopened.mtc.gate.validator.VerifyPrevious(t.Context(), standalone)
		require.ErrorContains(t, err, "operational mirror")
		journal := reopened.mtc.runtime.Journal.(*ledger.NoSQLJournal)
		// The common real-service fixture issued this request and persisted
		// its completed DER before invoking the stopped-service hook.
		retained, found, err := journal.CompletedCertificate([32]byte{1}, document.Limits.MaxCertificateBytes)
		require.NoError(t, err)
		require.True(t, found)
		require.True(t, bytes.Equal(standalone, retained))
		listener, err := net.Listen("tcp", cfg.MTC.Distribution.Address)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() { done <- reopened.mtcDistributionSrv.Serve(listener) }()
		rootPEM, err := os.ReadFile(cfg.MTC.Distribution.ClientRoot)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(rootPEM))
		clientIdentity, err := loadMTCClientIdentity(lifecycle.ClientCert, lifecycle.ClientKey, []byte("password"))
		require.NoError(t, err)
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{clientIdentity}, MinVersion: tls.VersionTLS13,
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 300 * time.Second}
		host, port, err := net.SplitHostPort(cfg.MTC.Distribution.Address)
		require.NoError(t, err)
		if cfg.MTC.Distribution.ServerName != "" {
			host = cfg.MTC.Distribution.ServerName
		}
		response, err := client.Get("https://" + net.JoinHostPort(host, port) + "/1/checkpoint")
		require.NoError(t, err)
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		require.NoError(t, response.Body.Close())
		require.NoError(t, readErr)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.NotEmpty(t, data)
		require.NoError(t, reopened.Stop())
		require.ErrorIs(t, <-done, http.ErrServerClosed)
	})
}

func TestMTCGenerationPinLoadingRefusals(t *testing.T) {
	fixture := newGenerationContinuityFixture(t, "bbolt", false)
	pin, err := truststate.EncodeTrustInstancePin(fixture.document.Instance)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, pin, 0600))
	digest := sha256.Sum256(pin)
	cfg := &config.MTCLifecycleConfig{TrustMode: "generation", InstancePinFile: path, InstancePinDigest: digest[:], MaxPolicyBytes: 64 << 10}
	loaded, err := loadMTCLifecycleTrustSource(cfg)
	require.NoError(t, err)
	_, ok := loaded.(mtcLifecycleGeneration)
	require.True(t, ok)
	for name, change := range map[string]func(*config.MTCLifecycleConfig){
		"unapproved":   func(c *config.MTCLifecycleConfig) { c.InstancePinDigest = make([]byte, 32) },
		"too small":    func(c *config.MTCLifecycleConfig) { c.MaxPolicyBytes = 32 },
		"missing":      func(c *config.MTCLifecycleConfig) { c.InstancePinFile += "-absent" },
		"mixed legacy": func(c *config.MTCLifecycleConfig) { c.PolicyDigest = make([]byte, 32) },
		"mode absent":  func(c *config.MTCLifecycleConfig) { c.TrustMode = "" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := *cfg
			change(&invalid)
			_, err := loadMTCLifecycleTrustSource(&invalid)
			require.Error(t, err)
		})
	}
}

func TestGenerationUnavailablePreservesDiagnostics(t *testing.T) {
	for name, test := range map[string]struct {
		cause       error
		unavailable bool
	}{
		"policy":        {errors.Join(truststate.ErrGenerationIncomplete, truststate.ErrGenerationPolicyMismatch), true},
		"heads and CRL": {errors.Join(truststate.ErrGenerationIncomplete, errors.Join(truststate.ErrGenerationHeadMismatch, truststate.ErrGenerationCRLMismatch)), true},
		"canceled":      {errors.Join(truststate.ErrGenerationIncomplete, context.Canceled), false},
		"close failed":  {errors.Join(truststate.ErrGenerationIncomplete, errors.New("close failed")), false},
		"foreign":       {truststate.ErrState, false},
		"nil":           {nil, false},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, test.unavailable, generationUnavailableOnly(test.cause)) })
	}
}
