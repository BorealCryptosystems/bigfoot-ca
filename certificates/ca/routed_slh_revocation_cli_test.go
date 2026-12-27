// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedSLHCLIRevocation(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false)
	for _, mode := range []string{"presented", "reference", "foreign-reference"} {
		t.Run(mode, func(t *testing.T) {
			leaf, key, _ := newSLHRevocationInput(t, f, profile)
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "leaf.key")
			chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw})
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
			require.NoError(t, os.WriteFile(certPath, chain, 0600))
			password, err := os.ReadFile(f.password)
			require.NoError(t, err)
			_, err = pemutil.Serialize(key, pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
			clear(password)
			require.NoError(t, err)
			id := leaf.id.String()
			if mode == "foreign-reference" {
				id = uuid.NewString()
			}
			args := []string{"ca", "revoke", "--cert=" + certPath, "--key=" + keyPath,
				"--password-file=" + f.password, "--root=" + f.root, "--ca-root=" + f.holderRoot,
				"--ca-url=" + f.client.base, "--authority-id=" + f.config.AuthorityConfig.AuthorityID,
				"--provisioner-id=" + transitionID, "--issuance-id=" + id}
			if mode == "reference" {
				args = append(args, "--slh-proof-reference-only")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			before := f.posts.Load()
			output, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			require.NoError(t, ctx.Err())
			require.Equal(t, before+1, f.posts.Load(), "CLI did not submit exactly one revocation")
			if mode == "foreign-reference" {
				require.Error(t, err)
				require.Contains(t, string(output), "HTTP 404")
				_, err = f.store.Revocation(leaf.id)
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.NoError(t, err, "CLI output: %s", output)
			require.Contains(t, string(output), "Issuance "+id+". Server reports CRL publication: false.")
			require.Contains(t, string(output), "Revocation recorded for serial "+leaf.cert.SerialNumber.String())
			_, err = f.store.Revocation(leaf.id)
			require.NoError(t, err)
		})
	}
}
