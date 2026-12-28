// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func continuityCLICommand(t *testing.T, f issuerContinuityFixture, action string, extra ...string) *exec.Cmd {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled continuity command")
	}
	config := filepath.Join(t.TempDir(), "registry.json")
	raw, err := json.Marshal(f.config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(config, raw, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	t.Cleanup(cancel)
	args := []string{"ca", "issuer", "continuity", action, f.file, "--offline", "--registry-dir", f.directory,
		"--registry-config", config, "--max-input-bytes", "1048576"}
	return exec.CommandContext(ctx, binary, append(args, extra...)...)
}

func continuityCLIOutput(t *testing.T, command *exec.Cmd) []byte {
	t.Helper()
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	out, err := command.Output()
	require.NoError(t, err, "%s", diagnostics.String())
	return out
}

func TestIssuerContinuityCLI(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := newIssuerContinuityFixture(t, engine, true)
			approved := f.write(t, f.document)
			out := continuityCLIOutput(t, continuityCLICommand(t, f, "inspect", "--json"))
			var observation map[string]string
			require.NoError(t, json.Unmarshal(out, &observation))
			require.Equal(t, hex.EncodeToString(approved[:]), observation["document"])
			require.Equal(t, f.target.Generation.String(), observation["generation"])
			require.Equal(t, hex.EncodeToString(f.target.Version[:]), observation["version"])
			require.Equal(t, hex.EncodeToString(f.target.Chain[:]), observation["chain"])
			require.Equal(t, hex.EncodeToString(f.scope[:]), observation["scope"])
			require.Equal(t, hex.EncodeToString(f.document.Proof.Candidate[:]), observation["candidate"])
			_, err := continuityCLICommand(t, f, "check", "--json").CombinedOutput()
			require.Error(t, err)
			_, err = continuityCLICommand(t, f, "prepare", "--fingerprint", hex.EncodeToString(f.scope[:])).CombinedOutput()
			require.Error(t, err)
			prepared := continuityCLIOutput(t, continuityCLICommand(t, f, "prepare", "--json", "--fingerprint", observation["document"]))
			require.JSONEq(t, string(out), string(prepared))
			checked := continuityCLIOutput(t, continuityCLICommand(t, f, "check", "--json"))
			require.JSONEq(t, string(out), string(checked))
			text := continuityCLIOutput(t, continuityCLICommand(t, f, "check"))
			for _, value := range observation {
				require.Contains(t, string(text), value)
			}
			_, err = continuityCLICommand(t, f, "prepare", "--fingerprint", observation["document"]).CombinedOutput()
			require.Error(t, err)
		})
	}
}

func TestIssuerContinuityCLIOutputFailure(t *testing.T) {
	f := newIssuerContinuityFixture(t, registry.Bolt, false)
	approved := f.write(t, f.document)
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	defer func() { require.NoError(t, writer.Close()) }()
	command := continuityCLICommand(t, f, "prepare", "--json", "--fingerprint", hex.EncodeToString(approved[:]))
	var diagnostics bytes.Buffer
	command.Stdout, command.Stderr = writer, &diagnostics
	require.Error(t, command.Run(), "lost output must not be reported as success")
	checked := continuityCLIOutput(t, continuityCLICommand(t, f, "check", "--json"))
	require.Contains(t, string(checked), hex.EncodeToString(f.document.Proof.Candidate[:]), "%s", diagnostics.String())
	s, err := registry.Open(f.directory, f.config)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	receipt, err := s.Receipt(f.issued)
	require.NoError(t, err)
	require.Equal(t, f.leaf, receipt.Leaf)
}
