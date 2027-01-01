// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package ca

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/stretchr/testify/require"
)

// A platform without operator ownership and locking must refuse the local
// channel, including when the service otherwise has a valid issuer registry.
func TestIssuerGuidedOperatorUnavailable(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	socket := filepath.Join(dir, "operator")
	info, err := os.Stat(dir)
	require.NoError(t, err)
	require.False(t, operatorOwns(info))
	lock, err := lockIssuerEndpoint(socket)
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	require.Nil(t, lock)
	require.ErrorIs(t, localEndpoint(socket), ErrIssuerServiceFile)

	t.Run("service", func(t *testing.T) {
		f := guidedInitial(t, registry.Bolt, nil, nil, guidedRun{})
		maintenancetest.PrivateDirectory(t, filepath.Dir(f.filename))
		writeIssuerDocument(t, f.filename, f.doc)
		owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
		require.NoError(t, err)
		require.NoError(t, owned.Close())
		f.doc.OperatorSocket = socket
		writeIssuerDocument(t, f.filename, f.doc)
		owned, err = LoadIssuerService(t.Context(), f.cfg, f.filename)
		require.ErrorIs(t, err, ErrIssuerServiceFile)
		require.Nil(t, owned)
		require.NoFileExists(t, socket)
	})

	in := IssuerLocalDeclaration{
		Alias:       "R2",
		AnchorFile:  filepath.Join(dir, "anchor.pem"),
		Fingerprint: strings.Repeat("ab", 32),
	}
	t.Run("SDK", func(t *testing.T) {
		ref, err := DeclareIssuerLocal(t.Context(), socket, in)
		require.ErrorIs(t, err, ErrIssuerServiceFile)
		require.Empty(t, ref)
	})
	t.Run("CLI", func(t *testing.T) {
		binary := os.Getenv("BIGFOOT_CLI_BIN")
		if binary == "" {
			t.Skip("CLI binary required")
		}
		cmd := exec.CommandContext(t.Context(), binary, "ca", "issuer", "declare",
			"--socket="+socket, "--alias="+in.Alias,
			"--anchor-file="+in.AnchorFile, "--fingerprint="+in.Fingerprint)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "BIGFOOTPATH="+dir, "STEPPATH="+dir)
		out, err := cmd.Output()
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Contains(t, string(exit.Stderr), ErrIssuerServiceFile.Error())
		require.Empty(t, out)
	})
}
