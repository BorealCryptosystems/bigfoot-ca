// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/conversion"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func conversionCLI(t *testing.T, args ...string) []byte {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled conversion command")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, append([]string{"ca", "issuer", "conversion"}, args...)...)
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	out, err := cmd.Output()
	require.NoError(t, err, "%s", diagnostics.String())
	return out
}

func TestIssuerConversionCLI(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := issuerConversionFixture(t, engine, "softkms")
			out := conversionCLI(t, "seal", f.doc.Source.Path, "--offline", "--engine", string(engine),
				"--max-files", "64", "--max-bytes", "67108864")
			var observation struct{ Seal registry.Digest }
			require.NoError(t, json.Unmarshal(out, &observation))
			require.Equal(t, f.doc.Source.Seal, observation.Seal)
			out = conversionCLI(t, "inspect", f.file, "--offline", "--max-input-bytes", "4194304")
			var inspection IssuerConversionInspection
			require.NoError(t, json.Unmarshal(out, &inspection))
			require.Equal(t, f.doc.Plan.Inventory, inspection.Inventory.Digest)
			require.Equal(t, f.doc.Plan.Issuers[0].KeyRef, inspection.KeyRef)
			dir, reportFile := filepath.Join(f.doc.Source.WorkDir, "target"), filepath.Join(t.TempDir(), "report.json")
			out = conversionCLI(t, "apply", f.file, "--offline", "--max-input-bytes", "4194304",
				"--registry-dir", dir, "--report", reportFile)
			var report conversion.Report
			require.NoError(t, json.Unmarshal(out, &report))
			saved, err := os.ReadFile(reportFile)
			require.NoError(t, err)
			require.JSONEq(t, string(out), string(saved))
			require.NotContains(t, string(saved), string(f.password))
			f.verify(t, dir, report)
		})
	}
}

func TestIssuerConversionCLIOutputFailure(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled conversion command")
	}
	f := issuerConversionFixture(t, registry.Bolt, "local")
	dir, reportFile := filepath.Join(f.doc.Source.WorkDir, "target"), filepath.Join(t.TempDir(), "report.json")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	defer func() { require.NoError(t, writer.Close()) }()
	args := []string{"ca", "issuer", "conversion", "apply", f.file, "--offline", "--max-input-bytes", "4194304",
		"--registry-dir", dir, "--report", reportFile}
	cmd := exec.CommandContext(ctx, binary, args...)
	var diagnostics bytes.Buffer
	cmd.Stdout, cmd.Stderr = writer, &diagnostics
	require.Error(t, cmd.Run(), "a broken output must not be reported as success")
	saved, err := os.ReadFile(reportFile)
	require.NoError(t, err, "%s", diagnostics.String())
	var report conversion.Report
	require.NoError(t, json.Unmarshal(saved, &report))
	f.verify(t, dir, report)
	_, err = exec.CommandContext(ctx, binary, args...).CombinedOutput()
	require.Error(t, err, "the retained report must never be overwritten")
	after, err := os.ReadFile(reportFile)
	require.NoError(t, err)
	require.Equal(t, saved, after)
}
