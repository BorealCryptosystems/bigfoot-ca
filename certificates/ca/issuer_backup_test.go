// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerBackupCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled backup command")
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := bootstrapSetup(t, engine, "local")
			candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
			require.NoError(t, err)
			require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope))
			service, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
			require.NoError(t, err)
			beforeHead, beforeCRL := f.state(t)
			pin := filepath.Join(t.TempDir(), "registry.json")
			raw, err := json.Marshal(service.RegistryConfiguration)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(pin, raw, 0600))
			archive := filepath.Join(t.TempDir(), "archive")
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			args := []string{"ca", "issuer", "backup", archive, "--offline", "--json",
				"--registry-dir", service.RegistryDirectory, "--registry-config", pin,
				"--max-rows", "2000", "--max-files", "64", "--max-bytes", "33554432",
				"--max-scopes", "10", "--max-open", "32"}
			out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			require.NoError(t, err, "%s", out)
			var result struct {
				Inventory registry.FrozenInventory `json:"inventory"`
				SHA256    string                   `json:"sha256"`
			}
			require.NoError(t, json.Unmarshal(out, &result))
			seal := result.Inventory.Digest()
			require.Equal(t, hex.EncodeToString(seal[:]), result.SHA256)
			require.Equal(t, service.RegistryConfiguration, result.Inventory.Config)
			require.Equal(t, service.Revision, result.Inventory.Revision)
			require.Len(t, result.Inventory.Scopes, 1)
			sealed, err := os.ReadFile(filepath.Join(archive, "frozen.json"))
			require.NoError(t, err)
			var inventory registry.FrozenInventory
			require.NoError(t, json.Unmarshal(sealed, &inventory))
			require.Equal(t, result.Inventory, inventory)
			_, err = exec.CommandContext(ctx, binary, args...).CombinedOutput()
			require.Error(t, err, "existing archive must not be overwritten")
			after, err := os.ReadFile(filepath.Join(archive, "frozen.json"))
			require.NoError(t, err)
			require.Equal(t, sealed, after)
			afterHead, afterCRL := f.state(t)
			require.Equal(t, beforeHead, afterHead)
			require.Equal(t, beforeCRL, afterCRL)
			// The same compiled CLI restores without opening any issuer key.
			target := filepath.Join(t.TempDir(), "restored")
			restoreArgs := []string{"ca", "issuer", "restore", archive, "--offline", "--json",
				"--registry-dir", target, "--registry-config", pin,
				"--inventory", filepath.Join(archive, "frozen.json"), "--seal", result.SHA256,
				"--max-rows", "2000", "--max-files", "64", "--max-bytes", "33554432",
				"--max-scopes", "10", "--max-open", "32"}
			out, err = exec.CommandContext(ctx, binary, restoreArgs...).CombinedOutput()
			require.NoError(t, err, "%s", out)
			var restored registry.Config
			require.NoError(t, json.Unmarshal(out, &restored))
			require.Equal(t, service.RegistryConfiguration, restored)
			store, err := registry.Open(target, restored)
			require.NoError(t, err)
			t.Cleanup(func() {
				if err := store.Close(); err != registry.ErrClosed {
					require.NoError(t, err)
				}
			})
			head, err := store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, beforeHead, head)
			crl, err := store.PublishedCRL(f.scope, time.Now().UTC())
			require.NoError(t, err)
			require.Equal(t, beforeCRL.Published.Fingerprint, sha256.Sum256(crl))
			status, err := store.CRLStatus(f.scope)
			require.NoError(t, err)
			require.Equal(t, beforeCRL, status)
			require.NoError(t, store.Close())
			out, err = exec.CommandContext(ctx, binary, restoreArgs...).CombinedOutput()
			require.Error(t, err, "%s", out)
		})
	}
}
