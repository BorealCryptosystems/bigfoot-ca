// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedCLIDaemonStops(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, allowed := range []bool{false, true} {
		name := "refused-by-CA"
		if allowed {
			name = "issued-but-reload-failed"
		}
		t.Run(name, func(t *testing.T) {
			f := newRevocationClientFixture(t, allowed)
			key := transitionKey(t, false)
			leaf := f.client.issueWithKey(t, "daemon.example", key, uuid.Nil, http.StatusCreated)
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "holder.pem"), filepath.Join(dir, "holder.key")
			chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw})
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
			require.NoError(t, os.WriteFile(certPath, chain, 0600))
			_, err := pemutil.Serialize(key, pemutil.ToFile(keyPath, 0600))
			require.NoError(t, err)
			serviceRoot, err := os.ReadFile(f.root)
			require.NoError(t, err)
			holderRoot, err := os.ReadFile(f.holderRoot)
			require.NoError(t, err)
			trustPath := filepath.Join(dir, "trust.pem")
			require.NoError(t, os.WriteFile(trustPath, append(serviceRoot, holderRoot...), 0600))
			args := []string{"ca", "renew", "--daemon", "--renew-period=1ms", "--ca-url=" + f.client.base, "--root=" + trustPath}
			if allowed {
				// The real OS rejects this nonexistent reload executable after
				// the real CA has issued and the CLI has installed its result.
				args = append(args, "--exec="+filepath.Join(dir, "missing-reload-command"))
			}
			args = append(args, certPath, keyPath)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			output, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			require.NoError(t, ctx.Err(), "daemon failed to stop within supervision limit")
			require.Error(t, err)
			require.Equal(t, int64(1), f.renewPosts.Load())
			require.NotContains(t, string(output), "next renewal in")
			current, readErr := os.ReadFile(certPath)
			require.NoError(t, readErr)
			if !allowed {
				require.Equal(t, chain, current)
				require.Contains(t, string(output), "certificate renewal refused")
				return
			}
			require.Contains(t, string(output), "missing-reload-command")
			require.Contains(t, string(output), "certificate daemon stopped")
			updatedChain, err := pemutil.ReadCertificateBundle(certPath)
			require.NoError(t, err)
			require.Len(t, updatedChain, 2)
			updated := updatedChain[0]
			require.NotEqual(t, leaf.cert.Raw, updated.Raw)
			require.Equal(t, leaf.cert.RawSubjectPublicKeyInfo, updated.RawSubjectPublicKeyInfo)
			require.NoError(t, updated.CheckSignatureFrom(leaf.issuer))
			receipt, err := f.store.ByLeaf(updated.Raw)
			require.NoError(t, err)
			require.Equal(t, leaf.id, receipt.Request.Previous)
			require.Contains(t, string(output), "Issuance "+receipt.ID.String()+".")
		})
	}
}
