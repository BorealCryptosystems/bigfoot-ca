// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Exercise the registered command, including urfave's command flag context.
func runLocalCARevocation(writer io.Writer, args ...string) (string, error) {
	var output bytes.Buffer
	app := cli.NewApp()
	app.Commands = []cli.Command{revokeCertificateCommand()}
	app.Writer = &output
	app.ErrWriter = io.Discard
	if writer != nil {
		app.Writer = writer
	}
	err := app.Run(append([]string{"bigfoot", "revoke"}, args...))
	return output.String(), err
}

func localCARevocationArgs(t *testing.T, f issuerLocalFixture) ([]string, string) {
	t.Helper()
	id := uuid.NewString()
	actor := sha256.Sum256([]byte("authorized local operator"))
	proof := sha256.Sum256([]byte("protected public mandate digest"))
	args := []string{"--local-ca-key=" + f.write(t, f.issuer), "--operation-id=" + id,
		"--reasonCode=CACompromise", "--actor-digest=" + inventoryHex(actor), "--proof-digest=" + inventoryHex(proof), "--json"}
	return append(args, f.flags()...), id
}

func TestLocalCARevocationCommand(t *testing.T) {
	for _, broken := range []bool{false, true} {
		f, _ := issuerImportedFixture(t)
		args, id := localCARevocationArgs(t, f)
		var writer io.Writer
		if broken {
			writer = issuerBrokenOutput{}
		}
		output, err := runLocalCARevocation(writer, args...)
		if broken {
			require.ErrorIs(t, err, io.ErrClosedPipe)
			require.Contains(t, err.Error(), "recorded but output failed")
		} else {
			require.NoError(t, err)
			var result map[string]any
			require.NoError(t, json.Unmarshal([]byte(output), &result))
			require.Equal(t, id, result["operation"])
			require.Equal(t, true, result["localBlocked"])
			require.Equal(t, "not-requested", result["parentRevocation"])
		}
		text, err := runLocalKeys(t, nil, append([]string{"ca-revocation", id, "--json"}, f.flags()...)...)
		require.NoError(t, err)
		require.Contains(t, text, id)
		require.NotContains(t, strings.ToLower(text), "actor")
		require.NotContains(t, strings.ToLower(text), "proof")
		for _, arg := range args {
			if strings.HasPrefix(arg, "--actor-digest=") || strings.HasPrefix(arg, "--proof-digest=") {
				_, digest, _ := strings.Cut(arg, "=")
				require.NotContains(t, text, digest)
			}
		}
		_, err = runLocalCARevocation(nil, args...)
		require.ErrorIs(t, err, registry.ErrConflict)
		require.Contains(t, err.Error(), "ca keys ca-revocation "+id)
	}
}

func TestLocalCARevocationRefusals(t *testing.T) {
	for _, extra := range []string{"--token=untrusted", "--key=untrusted", "--ca-url=https://unused.invalid", "--reasonCode=KeyCompromise", "--compromised-component=invalid", "--operation-id=invalid", "--offline=false", "--issuance-id=" + uuid.NewString()} {
		f, _ := issuerImportedFixture(t)
		args, id := localCARevocationArgs(t, f)
		_, err := runLocalCARevocation(nil, append(args, extra)...)
		require.Error(t, err, extra)
		store, err := registry.Open(f.dir, f.cfg)
		require.NoError(t, err)
		_, err = store.Compromise(registry.CompromiseRef{Source: registry.LocalCACompromise, ID: uuid.MustParse(id)})
		require.ErrorIs(t, err, registry.ErrMissing)
		require.NoError(t, store.Close())
	}
	f, _ := issuerImportedFixture(t)
	_, err := runLocalCARevocation(nil, "--registry-dir="+f.dir)
	require.ErrorContains(t, err, "requires --local-ca-key")
}

func TestLocalCARevocationBinary(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("real CLI requires BIGFOOT_CLI_BIN")
	}
	f, _ := issuerImportedFixture(t)
	args, id := localCARevocationArgs(t, f)
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(ctx, binary, append([]string{"ca", "revoke"}, args...)...).CombinedOutput()
		require.NoError(t, ctx.Err())
		return string(raw), err
	}
	out, err := run(append(args, "--token=untrusted")...)
	require.Error(t, err, out)
	require.Contains(t, out, "incompatible")
	out, err = run(args...)
	require.NoError(t, err, out)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	require.Equal(t, id, result["operation"])
	require.Equal(t, true, result["localBlocked"])
	out, err = keysBinaryRunner(t)(t, append([]string{"ca-revocation", id, "--json"}, f.flags()...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, id)
	out, err = run(args...)
	require.Error(t, err, out)
}
