// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func issuerImportedFixture(t *testing.T) (issuerLocalFixture, registry.Path) {
	t.Helper()
	f := newIssuerLocalFixture(t)
	_, err := runIssuerLocal(t, nil, f.trust()...)
	require.NoError(t, err)
	out, err := runIssuerLocal(t, nil, append(f.importArgs(), "--json")...)
	require.NoError(t, err)
	var imported issuerArchiveResult
	require.NoError(t, json.Unmarshal([]byte(out), &imported))
	version, err := issuerParseDigest(imported.Version)
	require.NoError(t, err)
	chain, err := issuerParseDigest(imported.Chain)
	require.NoError(t, err)
	return f, registry.Path{Generation: f.generation, Version: version, Chain: chain}
}

func TestIssuerScopeCommand(t *testing.T) {
	for _, broken := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "output-failure"}[broken], func(t *testing.T) {
			f, path := issuerImportedFixture(t)
			scope := registry.CRLScope{Owner: path, IDP: "https://ca.example/crl/first"}
			raw, err := json.Marshal(scope)
			require.NoError(t, err)
			file := filepath.Join(t.TempDir(), "scope.json")
			require.NoError(t, os.WriteFile(file, raw, 0600))
			var output io.Writer
			if broken {
				output = issuerBrokenOutput{}
			}
			args := append([]string{"crl-scope", file, "--json"}, f.flags()...)
			_, err = runIssuerLocal(t, output, args...)
			if broken {
				require.ErrorIs(t, err, io.ErrClosedPipe)
			} else {
				require.NoError(t, err)
			}
			s, err := registry.Open(f.dir, f.cfg)
			require.NoError(t, err)
			ref, err := s.CRLForURL(scope.IDP)
			require.NoError(t, err)
			status, err := s.CRLStatus(ref)
			require.NoError(t, err)
			require.Equal(t, scope, status.Policy)
			require.Empty(t, status.Reserved)
			require.NoError(t, s.Close())
			_, err = runIssuerLocal(t, nil, args...)
			require.Error(t, err, "registration is not replayed")
		})
	}
}

func TestIssuerParentCommand(t *testing.T) {
	for _, encoding := range []string{"DER", "PEM"} {
		t.Run(encoding, func(t *testing.T) {
			f, path := issuerImportedFixture(t)
			raw := f.parentCRL
			if encoding == "PEM" {
				raw = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: raw})
			}
			file := filepath.Join(t.TempDir(), "parent.crl")
			require.NoError(t, os.WriteFile(file, raw, 0600))
			args := append([]string{"parent-status", file, "--generation", path.Generation.String(), "--version", inventoryHex(path.Version), "--chain", inventoryHex(path.Chain)}, f.flags()...)
			_, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err, "no implicit status mode")
			args = append(args, "--max-age-seconds", "0", "--json")
			out, err := runIssuerLocal(t, nil, args...)
			require.NoError(t, err)
			var evidence registry.ParentEvidence
			require.NoError(t, json.Unmarshal([]byte(out), &evidence))
			require.Equal(t, path.Version, evidence.Version)
			require.False(t, evidence.Revoked)
			corrupt := append([]byte(nil), f.parentCRL...)
			corrupt[len(corrupt)-1] ^= 1
			require.NoError(t, os.WriteFile(file, corrupt, 0600))
			_, err = runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			s, err := registry.Open(f.dir, f.cfg)
			require.NoError(t, err)
			again, der, err := s.ParentStatus(path)
			require.NoError(t, err)
			require.Equal(t, evidence, again)
			require.Equal(t, f.parentCRL, der)
			require.NoError(t, s.Close())
		})
	}
}

func TestIssuerBootstrapCommandRefusals(t *testing.T) {
	for _, operation := range []string{"prepare-first", "publish-first-crl", "activate-first", "prepare-next", "publish-next-crl"} {
		for _, args := range [][]string{
			{operation},
			{operation, "missing.json", "--ca-config", "missing-ca.json"},
			{operation, "missing.json", "--offline", "--ca-config", "missing-ca.json", "--timeout", "0s"},
		} {
			_, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err)
		}
	}
}
