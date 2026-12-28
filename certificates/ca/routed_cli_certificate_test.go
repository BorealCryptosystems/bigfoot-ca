// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func exerciseSelectedCertificateCLI(t *testing.T, binary string, cfg *config.Config, instance *CA,
	f issuerListenerFixture, first, second transitionIssuer, provisionerPassword, profile string, limits composite.DERLimits,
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
			certPath, keyPath := filepath.Join(dir, "subject.crt"), filepath.Join(dir, "subject.key")
			rootPath, anchorPath := filepath.Join(dir, "service.pem"), filepath.Join(dir, "issuer.pem")
			passwordPath := filepath.Join(dir, "subject-password")
			password := []byte(rand.Text())
			defer clear(password)
			require.NoError(t, os.WriteFile(passwordPath, password, 0600))
			var roots []byte
			for _, root := range instance.auth.GetRootCertificates() {
				roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
			}
			require.NoError(t, os.WriteFile(rootPath, roots, 0600))
			require.NoError(t, os.WriteFile(anchorPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.issuer.parent.Raw}), 0600))
			kind := profile
			if kind == "ECDSA" {
				kind = "EC"
			}
			args := []string{"ca", "certificate", "--ca-url=https://" + cfg.Address, "--root=" + rootPath,
				"--ca-root=" + anchorPath, "--provisioner=witness", "--provisioner-password-file=" + provisionerPassword,
				"--password-file=" + passwordPath, "--kty=" + kind}
			if tc.selected != "" {
				args = append(args, "--issuer-generation="+tc.selected)
			}
			args = append(args, "selected.example", certPath, keyPath)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, args...)
			command.Dir = dir
			command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
			output, err := command.CombinedOutput()
			require.False(t, bytes.Contains(output, password), "subject password leaked")
			provisionerSecret, readErr := os.ReadFile(provisionerPassword)
			require.NoError(t, readErr)
			require.False(t, bytes.Contains(output, provisionerSecret), "provisioner password leaked")
			clear(provisionerSecret)
			if tc.refused {
				require.Error(t, err)
				require.Contains(t, string(output), "forbidden")
				_, err = os.Stat(certPath)
				require.ErrorIs(t, err, os.ErrNotExist)
				return
			}
			require.NoError(t, err, "certificate command: %s", output)
			encoded, err := os.ReadFile(certPath)
			require.NoError(t, err)
			leaf, tail := pem.Decode(encoded)
			require.NotNil(t, leaf)
			issuer, _ := pem.Decode(tail)
			require.NotNil(t, issuer)
			require.Equal(t, tc.issuer.cert.Raw, issuer.Bytes)
			require.NoError(t, composite.CheckMixedIssuer(leaf.Bytes, issuer.Bytes, limits))
			stored, err := f.store.ByLeaf(leaf.Bytes)
			require.NoError(t, err)
			require.Equal(t, tc.issuer.spec.Path, stored.Request.Path)
			require.Contains(t, string(output), "Issuance "+stored.ID.String()+".", "CLI discarded the issued reference")
			certificate, err := x509.ParseCertificate(leaf.Bytes)
			require.NoError(t, err)
			encodedKey, err := os.ReadFile(keyPath)
			require.NoError(t, err)
			block, _ := pem.Decode(encodedKey)
			require.NotNil(t, block)
			require.True(t, block.Type == "ENCRYPTED PRIVATE KEY" || x509.IsEncryptedPEMBlock(block))
			var key any
			if _, profileErr := composite.ProfileFromName(profile); profileErr == nil {
				require.Equal(t, "ENCRYPTED PRIVATE KEY", block.Type)
				der, decryptErr := pemutil.DecryptPKCS8PrivateKey(block.Bytes, password)
				require.NoError(t, decryptErr)
				key, err = composite.ParsePKCS8PrivateKey(der, limits)
				clear(der)
			} else {
				key, err = pemutil.Parse(encodedKey, pemutil.WithPassword(password))
			}
			require.NoError(t, err)
			var spki []byte
			switch key := key.(type) {
			case *composite.PrivateKey:
				defer key.Destroy()
				public, publicErr := key.PublicKey()
				require.NoError(t, publicErr)
				spki, err = composite.MarshalSubjectPublicKeyInfo(public, limits)
			case *slhdsa.PrivateKey:
				spki, err = slhdsa.MarshalSPKI(key.PublicKey())
			case crypto.Signer:
				spki, err = x509.MarshalPKIXPublicKey(key.Public())
			default:
				t.Fatalf("unexpected subject key type %T", key)
			}
			require.NoError(t, err)
			require.Equal(t, certificate.RawSubjectPublicKeyInfo, spki)
		})
	}
}
