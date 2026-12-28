// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

type issuerMaintenanceFixture struct {
	bootstrapFixture
	service  IssuerServiceFile
	runtime  string
	caConfig string
}

func maintenanceSetup(t *testing.T, engine registry.Engine, mode string) issuerMaintenanceFixture {
	t.Helper()
	f := bootstrapSetup(t, engine, mode)
	policy := f.doc.Policies.Certificates[0]
	policy.Global.Revoke = decision.Allow
	f.doc.Policies.Revocation = []authority.RevocationGrant{{Policy: policy, Token: true, Self: true}}
	writeBootstrap(t, f.file, f.doc)
	candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
	require.NoError(t, err)
	require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope))
	service, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "runtime.json")
	writeIssuerDocument(t, file, *service)
	cfg := filepath.Join(t.TempDir(), "ca.json")
	require.NoError(t, f.cfg.Save(cfg))
	return issuerMaintenanceFixture{bootstrapFixture: f, service: *service, runtime: file, caConfig: cfg}
}

func (f issuerMaintenanceFixture) requirePublication(t *testing.T) observedLeaf {
	t.Helper()
	owned, err := LoadIssuerService(t.Context(), f.cfg, f.runtime)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	instance, err := New(f.cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(owned.Service()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	client := newTransitionClient(t, f.cfg, roots, f.signer)
	leaf := client.issue(t, "maintenance.example", false, f.generation, http.StatusCreated)
	client.revoke(t, leaf)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	return leaf
}

func (f issuerMaintenanceFixture) command(t *testing.T, binary string, output io.Writer) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "ca", "issuer", "refresh-crls", f.runtime,
		"--offline", "--ca-config", f.caConfig, "--json")
	if output != nil {
		cmd.Stdout = output
		return cmd.Run()
	}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("maintenance command failed: %w; output: %.1024s", err, raw)
	}
	var result struct {
		Revision  uint64 `json:"revision"`
		Candidate string `json:"candidate"`
	}
	require.NoError(t, json.Unmarshal(raw, &result))
	require.Equal(t, f.service.Revision.Number, result.Revision)
	require.Equal(t, hex.EncodeToString(f.service.Revision.Candidate[:]), result.Candidate)
	return nil
}

func exerciseIssuerMaintenance(t *testing.T, f issuerMaintenanceFixture, run func() error) {
	t.Helper()
	head, initial := f.state(t)
	require.NoError(t, run())
	unchangedHead, unchanged := f.state(t)
	require.Equal(t, head, unchangedHead)
	require.Equal(t, initial, unchanged, "fresh publication must not be signed again")
	leaf := f.requirePublication(t)
	_, due := f.state(t)
	require.Greater(t, due.Sequence, due.Published.Covered)
	require.NoError(t, run())
	afterHead, after := f.state(t)
	require.Equal(t, head, afterHead)
	require.Nil(t, after.Pending)
	require.Equal(t, due.Sequence, after.Published.Covered)
	require.NotEqual(t, initial.Published.Number, after.Published.Number)
	store, err := registry.Open(f.service.RegistryDirectory, f.service.RegistryConfiguration)
	require.NoError(t, err)
	der, readErr := store.PublishedCRL(f.scope, time.Now().UTC())
	require.NoError(t, store.Close())
	require.NoError(t, readErr)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(leaf.issuer))
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Equal(t, leaf.cert.SerialNumber, list.RevokedCertificateEntries[0].SerialNumber)
	require.NoError(t, run())
	_, repeated := f.state(t)
	require.Equal(t, after, repeated)
	opened, err := LoadIssuerService(t.Context(), f.cfg, f.runtime)
	require.NoError(t, err)
	require.NoError(t, opened.Close())
}

func TestIssuerMaintenanceSDK(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				f := maintenanceSetup(t, engine, mode)
				exerciseIssuerMaintenance(t, f, func() error {
					revision, err := RefreshIssuerCRLs(t.Context(), f.cfg, f.runtime)
					if err == nil {
						require.Equal(t, f.service.Revision, revision)
					}
					return err
				})
			})
		}
	}
}

func TestIssuerMaintenanceCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for real maintenance commands")
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				f := maintenanceSetup(t, engine, mode)
				exerciseIssuerMaintenance(t, f, func() error { return f.command(t, binary, nil) })
			})
		}
	}
}

func TestIssuerMaintenanceLostOutput(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for maintenance output failure")
	}
	f := maintenanceSetup(t, registry.Bolt, "local")
	exerciseIssuerMaintenance(t, f, func() error {
		require.ErrorIs(t, f.command(t, binary, bootstrapOutputFailure{}), io.ErrClosedPipe)
		return nil
	})
}

func TestIssuerMaintenanceTextOutput(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for maintenance text output")
	}
	f := maintenanceSetup(t, registry.Bolt, "local")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, binary, "ca", "issuer", "refresh-crls", f.runtime,
		"--offline", "--ca-config", f.caConfig).CombinedOutput()
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("CRL maintenance completed for revision %d candidate %x.\n",
		f.service.Revision.Number, f.service.Revision.Candidate), string(raw))
}
