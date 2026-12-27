// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// This revokes the original certificate after the fixture has independently
// revoked its rekeyed replacement through the existing text-output path.
func checkACMERevocationJSON(t *testing.T, binary string, common []string, cert, root, server string) {
	t.Helper()
	args := append([]string{"ca", "revoke"}, common...)
	args = append(args, "--json", "--cert", cert, "--ca-root", root, "--check-crl", "--ca-url", server)
	command := exec.CommandContext(t.Context(), binary, args...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	require.NoError(t, err, "ACME JSON revocation failed")
	var result revocationReport
	require.NoError(t, json.Unmarshal(out, &result))
	chain, err := readKEMCertificateBundle(cert)
	require.NoError(t, err)
	require.Equal(t, "recorded", result.Status)
	require.Equal(t, chain[0].SerialNumber.String(), result.Serial)
	require.Empty(t, result.IssuanceID)
	require.Nil(t, result.ServerPublished)
	require.Equal(t, "present", result.CRLCheck)
	require.NotNil(t, result.CRL)
	require.True(t, result.CRL.Present)
	require.NotEmpty(t, result.IssuerSHA256)
}
