// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/conversion"
	"github.com/stretchr/testify/require"
)

func TestIssuerConversionArguments(t *testing.T) {
	for _, args := range [][]string{
		{"seal"}, {"inspect"}, {"apply"},
		{"seal", "source", "--offline", "--engine", "postgresql", "--max-files", "1", "--max-bytes", "100"},
		{"seal", "source", "--engine", "bbolt"},
		{"inspect", "manifest", "--offline", "--max-input-bytes", "0"},
		{"inspect", "manifest", "--offline", "--max-input-bytes", "100", "--timeout", "0s"},
		{"apply", "manifest", "--offline", "--max-input-bytes", "100", "--registry-dir", "relative", "--report", "relative"},
	} {
		_, err := runIssuerLocal(t, nil, append([]string{"conversion"}, args...)...)
		require.Error(t, err)
	}
}

func TestIssuerConversionReportPlacement(t *testing.T) {
	base := t.TempDir()
	source, witness, target := filepath.Join(base, "source"), filepath.Join(base, "witness"), filepath.Join(base, "target")
	manifest := filepath.Join(base, "manifest.json")
	raw, err := json.Marshal(casdk.IssuerConversionFile{Source: conversion.Source{Path: source, WitnessPath: witness}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifest, raw, 0600))
	for _, report := range []string{source, witness, target, filepath.Join(source, "report"), filepath.Join(witness, "report"), filepath.Join(target, "report")} {
		_, err := runIssuerLocal(t, nil, "conversion", "apply", manifest, "--offline", "--max-input-bytes", "4096",
			"--registry-dir", target, "--report", report)
		require.ErrorContains(t, err, "outside the source, witness and target")
		_, err = os.Stat(report)
		require.True(t, os.IsNotExist(err))
	}
}
