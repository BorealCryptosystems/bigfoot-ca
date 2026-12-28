// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func issuerRestoreFixture(t *testing.T) (issuerLocalFixture, string, registry.FrozenInventory) {
	t.Helper()
	f := newIssuerLocalFixture(t)
	archive := filepath.Join(t.TempDir(), "archive")
	_, err := runIssuerLocal(t, nil, issuerBackupArgs(f, archive)...)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(archive, "frozen.json"))
	require.NoError(t, err)
	var inventory registry.FrozenInventory
	require.NoError(t, json.Unmarshal(raw, &inventory))
	return f, archive, inventory
}

func issuerRestoreArgs(f issuerLocalFixture, archive, target string, inventory registry.FrozenInventory) []string {
	args := issuerBackupArgs(f, archive)
	args[0] = "restore"
	return append(args, "--registry-dir", target, "--inventory", filepath.Join(archive, "frozen.json"), "--seal", inventoryHex(inventory.Digest()))
}

func TestIssuerRestoreOutput(t *testing.T) {
	for _, mode := range []string{"text", "json", "broken"} {
		t.Run(mode, func(t *testing.T) {
			f, archive, inventory := issuerRestoreFixture(t)
			target := filepath.Join(t.TempDir(), "target")
			before, backup := inventoryCLIHash(t, f.dir), inventoryCLIHash(t, archive)
			args := issuerRestoreArgs(f, archive, target, inventory)
			var writer io.Writer
			if mode == "broken" {
				writer = issuerBrokenOutput{}
			} else if mode == "json" {
				args = append(args, "--json")
			}
			out, err := runIssuerLocal(t, writer, args...)
			if mode == "broken" {
				require.ErrorIs(t, err, io.ErrClosedPipe)
				require.ErrorContains(t, err, "installation completed but output failed")
			} else {
				require.NoError(t, err)
			}
			s, err := registry.Open(target, f.cfg)
			require.NoError(t, err)
			csr, err := s.InitialCSR()
			require.NoError(t, err)
			require.Equal(t, f.csr, csr)
			require.NoError(t, s.Close())
			if mode == "json" {
				var result registry.Config
				require.NoError(t, json.Unmarshal([]byte(out), &result))
				require.Equal(t, f.cfg, result)
			} else if mode == "text" {
				require.Contains(t, out, "Registry restored")
			}
			installed := inventoryCLIHash(t, target)
			_, err = runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.Equal(t, installed, inventoryCLIHash(t, target))
			require.Equal(t, before, inventoryCLIHash(t, f.dir))
			require.Equal(t, backup, inventoryCLIHash(t, archive))
		})
	}
}

func TestIssuerRestoreRefusals(t *testing.T) {
	f, archive, inventory := issuerRestoreFixture(t)
	for _, kind := range []string{"offline", "config", "seal", "inventory", "duplicate", "unknown-field", "trailing", "case-alias", "timeout", "max-rows", "inside-archive"} {
		t.Run(kind, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "target")
			args := issuerRestoreArgs(f, archive, target, inventory)
			switch kind {
			case "offline":
				args = append(args, "--offline=false")
			case "config":
				_, pin, _ := inventoryCLISite(t)
				args = append(args, "--registry-config", pin)
			case "seal":
				args = append(args, "--seal", "")
			case "inventory":
				args = append(args, "--inventory", "")
			case "timeout":
				args = append(args, "--timeout", "0s")
			case "max-rows":
				args = append(args, "--max-rows", "1")
			case "inside-archive":
				target = filepath.Join(archive, "target")
				args = append(args, "--registry-dir", target)
			default:
				raw, err := json.Marshal(inventory)
				require.NoError(t, err)
				switch kind {
				case "duplicate":
					raw = append([]byte(`{"Rows":0,`), raw[1:]...)
				case "unknown-field":
					raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
				case "trailing":
					raw = append(raw, []byte(" {}")...)
				case "case-alias":
					raw[2] = 'c'
				}
				path := filepath.Join(t.TempDir(), "inventory.json")
				require.NoError(t, os.WriteFile(path, raw, 0600))
				args = append(args, "--inventory", path)
			}
			_, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.NoDirExists(t, target)
		})
	}
}
