// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func issuerBackupArgs(f issuerLocalFixture, archive string) []string {
	return append([]string{"backup", archive, "--max-rows", "2000", "--max-files", "64",
		"--max-bytes", "33554432", "--max-scopes", "10", "--max-open", "32"}, f.flags()...)
}

func TestIssuerBackupOutput(t *testing.T) {
	for _, mode := range []string{"text", "json", "broken"} {
		t.Run(mode, func(t *testing.T) {
			f := newIssuerLocalFixture(t)
			archive := filepath.Join(t.TempDir(), "archive")
			before := inventoryCLIHash(t, f.dir)
			args := issuerBackupArgs(f, archive)
			var writer io.Writer
			if mode == "broken" {
				writer = issuerBrokenOutput{}
			} else if mode == "json" {
				args = append(args, "--json")
			}
			out, err := runIssuerLocal(t, writer, args...)
			if mode == "broken" {
				require.ErrorIs(t, err, io.ErrClosedPipe)
			} else {
				require.NoError(t, err)
			}
			raw, err := os.ReadFile(filepath.Join(archive, "frozen.json"))
			require.NoError(t, err)
			var inventory registry.FrozenInventory
			require.NoError(t, json.Unmarshal(raw, &inventory))
			require.Equal(t, f.cfg, inventory.Config)
			require.NotZero(t, inventory.Digest())
			if mode == "json" {
				var result struct {
					Inventory registry.FrozenInventory `json:"inventory"`
					SHA256    string                   `json:"sha256"`
				}
				require.NoError(t, json.Unmarshal([]byte(out), &result))
				require.Equal(t, inventory, result.Inventory)
				require.Equal(t, inventoryHex(inventory.Digest()), result.SHA256)
			} else if mode == "text" {
				require.Contains(t, out, inventoryHex(inventory.Digest()))
			}
			require.Equal(t, before, inventoryCLIHash(t, f.dir))
			sealed := inventoryCLIHash(t, archive)
			_, err = runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.Equal(t, sealed, inventoryCLIHash(t, archive))
			_, err = registry.Open(archive, f.cfg)
			require.Error(t, err, "an archive is not a runnable registry")
		})
	}
}

func TestIssuerBackupRefusals(t *testing.T) {
	f := newIssuerLocalFixture(t)
	before := inventoryCLIHash(t, f.dir)
	for _, flag := range []string{"max-rows", "max-files", "max-bytes", "max-scopes", "max-open", "timeout"} {
		for _, value := range []string{"0", "-1"} {
			t.Run(flag+value, func(t *testing.T) {
				archive := filepath.Join(t.TempDir(), "refused")
				args := issuerBackupArgs(f, archive)
				if flag == "timeout" {
					value += "s"
				}
				_, err := runIssuerLocal(t, nil, append(args, "--"+flag, value)...)
				require.Error(t, err)
				require.NoDirExists(t, archive)
			})
		}
	}
	for _, kind := range []string{"offline", "bounds", "config", "directory", "extra-argument", "inside-source"} {
		t.Run(kind, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "refused")
			args := issuerBackupArgs(f, archive)
			switch kind {
			case "offline":
				args = append(args, "--offline=false")
			case "bounds":
				args = append([]string{"backup", archive}, f.flags()...)
			case "config":
				_, foreign, _ := inventoryCLISite(t)
				args = append(args, "--registry-config", foreign)
			case "directory":
				args = append(args, "--registry-dir", "relative")
			case "extra-argument":
				args = append(args, "extra")
			case "inside-source":
				archive = filepath.Join(f.dir, "refused")
				args[1] = archive
			}
			_, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.NoDirExists(t, archive)
		})
	}
	require.Equal(t, before, inventoryCLIHash(t, f.dir))
}

func TestIssuerBackupBoundsAndOwnership(t *testing.T) {
	f := newIssuerLocalFixture(t)
	archive := filepath.Join(t.TempDir(), "archive")
	args := issuerBackupArgs(f, archive)
	_, err := runIssuerLocal(t, nil, append(args, "--max-rows", "1")...)
	require.Error(t, err)
	require.NoDirExists(t, archive)
	owner, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	_, backupErr := runIssuerLocal(t, nil, args...)
	require.NoError(t, owner.Close())
	require.Error(t, backupErr)
	require.NoDirExists(t, archive)
	out, err := runIssuerLocal(t, nil, args...)
	require.NoError(t, err)
	require.True(t, strings.Contains(out, "Inventory SHA-256"))
}
