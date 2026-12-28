// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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
	separateToken bool,
) {
	t.Helper()
	cases := []struct {
		name     string
		selected string
		issuer   transitionIssuer
		refused  bool
	}{
		{"selected", first.spec.Path.Generation.String(), first, false},
		{"default", "", second, false},
		{"unassigned", uuid.NewString(), first, true},
	}
	if separateToken {
		cases = append(cases, cases[0], cases[0])
		cases[3].name = "fingerprint"
		cases[4].name = "changed-CSR"
		cases[4].refused = true
	}
	for _, tc := range cases {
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
			var ott string
			if separateToken {
				ott = selectedCLIToken(t, binary, cfg, dir, rootPath, passwordPath, csrPath, csr, tc.selected, tc.name == "fingerprint")
				args = append(args, "--token="+ott)
				if tc.name == "changed-CSR" {
					changed, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
						Subject: pkix.Name{
							CommonName: "selected.example", Country: []string{cfg.AuthorityConfig.Template.Country},
							Organization: []string{cfg.AuthorityConfig.Template.Organization},
							Locality:     []string{cfg.AuthorityConfig.Template.Locality},
						},
						DNSNames: []string{"selected.example"},
					}, transitionKey(t, false))
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: changed}), 0600))
				}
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
			if ott != "" {
				require.NotContains(t, string(output), ott, "token leaked by CLI")
			}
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
			require.Contains(t, string(output), "Issuance "+stored.ID.String()+".", "CLI discarded the issued reference")
		})
	}
}

func selectedCLIToken(t *testing.T, binary string, cfg *config.Config, dir, root, passwordPath, csrPath string, csr []byte, selected string, fingerprint bool) string {
	t.Helper()
	path := filepath.Join(dir, "authorization.jwt")
	args := []string{"ca", "token", "--ca-url=https://" + cfg.Address, "--root=" + root,
		"--provisioner=witness", "--provisioner-password-file=" + passwordPath, "--output-file=" + path}
	if selected != "" {
		args = append(args, "--issuer-generation="+selected)
	}
	digest := sha256.Sum256(csr)
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	if fingerprint {
		args = append(args, "--cnf="+expected)
	} else {
		args = append(args, "--cnf-file="+csrPath)
	}
	args = append(args, "selected.example")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
	output, err := command.CombinedOutput()
	require.NoError(t, err, "token command failed: %s", output)
	encoded, err := os.ReadFile(path)
	require.NoError(t, err)
	defer clear(encoded)
	require.NotEmpty(t, encoded)
	require.False(t, bytes.Contains(output, encoded), "token exposed on stdout despite output file")
	password, err := os.ReadFile(passwordPath)
	require.NoError(t, err)
	require.False(t, bytes.Contains(output, password), "credential leaked by token command")
	clear(password)
	parsed, err := jose.ParseSigned(string(encoded))
	require.NoError(t, err)
	var claims struct {
		Generation string            `json:"issuerGeneration"`
		CNF        map[string]string `json:"cnf"`
	}
	provisioners := cfg.AuthorityConfig.Provisioners
	p := provisioners[len(provisioners)-1].(*provisioner.JWK)
	require.NoError(t, parsed.Claims(p.Key.Key, &claims))
	require.Equal(t, selected, claims.Generation)
	require.Equal(t, expected, claims.CNF["x5rt#S256"])
	return string(encoded)
}
