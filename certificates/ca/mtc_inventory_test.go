// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCInventoryClosedJournalAndCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if binary == "" {
		t.Skip("integration test requires BIGFOOT_MTC_CLI_BIN; qualification runner supplies and verifies it")
	}
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			selected, _, err := x.selector.current(t.Context())
			require.NoError(t, err)
			template, spki := mtcAppendSubject(t)
			_, err = selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
			require.NoError(t, err)
			worker := &mtcFamilyCheckpoint{family: x.selector}
			advanced, err := worker.Step(t.Context())
			require.NoError(t, err)
			require.True(t, advanced)
			require.NoError(t, worker.Close())
			require.NoError(t, selected.Close())
			require.NoError(t, x.viewOwner.Shutdown())
			require.NoError(t, x.owner.Shutdown())
			x.stopGuard()
			x.stopMirror()
			before := [2]uint64{x.guardCalls.Load(), x.mirrorCalls.Load()}
			report, err := InspectMTCInventory(t.Context(), x.cfg, time.Now(), 100, 1<<20, 300*time.Second)
			unsupported := runtime.GOOS == "windows" && (driver == "badger" || driver == "badgerv2")
			const unavailable = "MTC inventory store is unavailable"
			if unsupported {
				// The public error intentionally hides storage details. Prove
				// the exact refusal through the same read-only NoSQL opener.
				require.EqualError(t, err, unavailable)
				require.Zero(t, report)
				store, openErr := db.OpenExistingForRole(x.cfg.DB, database.FileOptions{
					ReadOnly: true, ExistingOnly: true, LockTimeout: 300 * time.Second,
				})
				if store != nil {
					require.NoError(t, store.Shutdown())
					t.Fatal("unexpected read-only Badger store on Windows")
				}
				require.EqualError(t, openErr, "Error opening database of Type "+driver+
					": error opening Badger database: Read-only mode is not supported on Windows")
			} else {
				require.NoError(t, err)
				require.Equal(t, uint16(2), report.CurrentLog)
				require.Len(t, report.Logs, 2)
				require.Equal(t, uint64(1), report.Logs[0].State.Size)
				require.Equal(t, uint64(1), report.Logs[0].DurableCheckpoint.Size)
				require.Len(t, report.Logs[0].CheckpointNoteSHA256, 64)
				require.Equal(t, hex.EncodeToString(x.cfg.MTC.MirrorID), report.Logs[0].MirrorID)
				require.Zero(t, report.Logs[1].State.Size)
				require.Empty(t, report.Logs[1].CheckpointNoteSHA256)
				_, err = InspectMTCInventory(t.Context(), x.cfg, time.Now(), 3, 1<<20, 300*time.Second)
				require.ErrorIs(t, err, ledger.ErrLimit)
				_, err = InspectMTCInventory(t.Context(), x.cfg, time.Now(), 100, 1, 300*time.Second)
				require.ErrorIs(t, err, ledger.ErrLimit)
			}
			// The SDK fixture uses a partial distribution descriptor solely for
			// URI derivation. Serialize its valid offline configuration, not that
			// deliberately incomplete runtime-only descriptor.
			x.cfg.MTC.Public, x.cfg.MTC.LDP = nil, nil
			wire, err := json.Marshal(x.cfg)
			require.NoError(t, err)
			configFile := filepath.Join(t.TempDir(), "ca.json")
			_, err = config.ParseConfigurationBytes(wire, configFile)
			require.NoError(t, err, "serialized fixture must be a valid operator configuration")
			require.NoError(t, os.WriteFile(configFile, wire, 0600))
			command := exec.CommandContext(t.Context(), binary, "ca", "inventory", "--mtc-config", configFile, "--json")
			output, err := command.Output()
			if unsupported {
				requireInventoryRefusal(t, output, err, unavailable)
			} else {
				require.NoError(t, err, "real inventory CLI")
				var actual MTCInventoryReport
				require.NoError(t, json.Unmarshal(output, &actual))
				require.Equal(t, report.Logs, actual.Logs)
				require.Equal(t, report.CAID, actual.CAID)
			}
			command = exec.CommandContext(t.Context(), binary, "ca", "inventory", "--mtc-config", configFile, "--registry-dir", "unused")
			output, err = command.Output()
			requireInventoryRefusal(t, output, err, "--registry-dir does not apply to MTC inventory")
			require.Equal(t, before, [2]uint64{x.guardCalls.Load(), x.mirrorCalls.Load()}, "inventory contacted a peer")
		})
	}
}

func requireInventoryRefusal(t *testing.T, output []byte, err error, diagnostic string) {
	t.Helper()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 1, exit.ExitCode())
	require.Empty(t, output)
	require.Equal(t, diagnostic, strings.TrimSpace(string(exit.Stderr)))
}
