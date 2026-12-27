// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func prepareSelectionProvisioner(t *testing.T, p *provisioner.JWK, key *jose.JSONWebKey) string {
	t.Helper()
	password := []byte(rand.Text())
	defer clear(password)
	encrypted, err := jose.EncryptJWK(key, password)
	require.NoError(t, err)
	p.EncryptedKey = encrypted.FullSerialize()
	path := filepath.Join(t.TempDir(), "provisioner-password")
	require.NoError(t, os.WriteFile(path, password, 0600))
	return path
}

// This is the distributed CLI entry point against a real CA. The CLI fetches
// the actual provisioner, decrypts its synthetic key, binds and signs the JWK
// token, submits the exact CSR, verifies the returned chain and writes it.
func exerciseSelectedCLI(t *testing.T, binary string, cfg *config.Config, instance *CA,
	f issuerListenerFixture, first, second transitionIssuer, passwordPath string, csr []byte, limits composite.DERLimits,
) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		selected string
		issuer   transitionIssuer
		refused  bool
	}{
		{"selected", first.spec.Path.Generation.String(), first, false},
		{"default", "", second, false},
		{"unassigned", uuid.NewString(), first, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			csrPath := filepath.Join(dir, "subject.csr")
			certPath := filepath.Join(dir, "subject.crt")
			rootPath := filepath.Join(dir, "service-root.pem")
			anchorPath := filepath.Join(dir, "issuer-root.pem")
			var serviceRoots []byte
			for _, root := range instance.auth.GetRootCertificates() {
				serviceRoots = append(serviceRoots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
			}
			require.NoError(t, os.WriteFile(rootPath, serviceRoots, 0600))
			require.NoError(t, os.WriteFile(anchorPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.issuer.parent.Raw}), 0600))
			require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0600))
			args := []string{"ca", "sign", "--ca-url=https://" + cfg.Address, "--root=" + rootPath,
				"--ca-root=" + anchorPath, "--provisioner=witness", "--provisioner-password-file=" + passwordPath}
			if tc.selected != "" {
				args = append(args, "--issuer-generation="+tc.selected)
			}
			args = append(args, csrPath, certPath)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, args...)
			command.Dir = dir
			command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
			output, err := command.CombinedOutput()
			password, readErr := os.ReadFile(passwordPath)
			require.NoError(t, readErr)
			require.False(t, bytes.Contains(output, password), "credential leaked by CLI")
			clear(password)
			if tc.refused {
				require.Error(t, err)
				require.Contains(t, string(output), "forbidden")
				_, err := os.Stat(certPath)
				require.ErrorIs(t, err, os.ErrNotExist)
				return
			}
			require.NoError(t, err, "CLI output: %s", output)
			bundle, err := os.ReadFile(certPath)
			require.NoError(t, err)
			leaf, tail := pem.Decode(bundle)
			require.NotNil(t, leaf)
			issuer, _ := pem.Decode(tail)
			require.NotNil(t, issuer)
			require.Equal(t, tc.issuer.cert.Raw, issuer.Bytes)
			require.NoError(t, composite.CheckMixedIssuer(leaf.Bytes, issuer.Bytes, limits))
			stored, err := f.store.ByLeaf(leaf.Bytes)
			require.NoError(t, err)
			require.Equal(t, tc.issuer.spec.Path, stored.Request.Path)
		})
	}
}
