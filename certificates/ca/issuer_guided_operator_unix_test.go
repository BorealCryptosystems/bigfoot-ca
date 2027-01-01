// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package ca

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerGuidedOperatorBoundary(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "local")
	require.NoError(t, localEndpoint(socket))
	link := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(dir, link))
	require.ErrorIs(t, localEndpoint(filepath.Join(link, "local")), ErrIssuerServiceFile)
	require.NoError(t, os.Chmod(dir, 0750))
	require.ErrorIs(t, localEndpoint(socket), ErrIssuerServiceFile)
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.WriteFile(socket, []byte("occupied"), 0600))
	_, err := DeclareIssuerLocal(t.Context(), socket, IssuerLocalDeclaration{Alias: "invalid"})
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	require.ErrorIs(t, localEndpoint("relative/socket"), ErrIssuerServiceFile)
}

func TestIssuerGuidedSDK(t *testing.T) {
	t.Run("same-dn", func(t *testing.T) {
		for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
			t.Run(string(engine), func(t *testing.T) { exerciseGuidedTopology(t, "", engine, false, nil, nil, guidedRun{sameDN: true}) })
		}
	})
	t.Run("same-dn-shared", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{sameDN: true, continuous: true})
	})
	t.Run("existing-target", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{coverage: true})
	})
	exerciseGuidedIssuer(t, "", registry.Bolt, false, nil)
	t.Run("retirement", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{retire: true})
	})
}

func TestIssuerGuidedCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	t.Run("same-dn", func(t *testing.T) {
		for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
			t.Run(string(engine), func(t *testing.T) {
				exerciseGuidedTopology(t, binary, engine, false, nil, nil, guidedRun{sameDN: true})
			})
		}
	})
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			exerciseGuidedIssuer(t, binary, engine, true, nil)
			t.Run("retirement", func(t *testing.T) { exerciseGuidedTopology(t, binary, engine, true, nil, nil, guidedRun{retire: true}) })
		})
	}
}
