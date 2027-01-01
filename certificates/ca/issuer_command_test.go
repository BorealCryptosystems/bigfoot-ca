// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func issuerCommandBinary(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CA_BIN to run the real server command")
	}
	return binary
}

func TestIssuerServerCommand(t *testing.T) {
	binary := issuerCommandBinary(t)
	for _, software := range []bool{false, true} {
		name := "local"
		if software {
			name = "softkms"
		}
		t.Run(name, func(t *testing.T) { exerciseIssuerServerCommand(t, binary, name) })
	}
}

func TestIssuerServerCommandPKCS11(t *testing.T) {
	if os.Getenv("BIGFOOT_PKCS11_TEST_MODULE") == "" {
		t.Skip("set the real PKCS#11 test module and token")
	}
	exerciseIssuerServerCommand(t, issuerCommandBinary(t), "pkcs11")
}

func exerciseIssuerServerCommand(t *testing.T, binary, mode string) {
	f := issuerFileSetupMode(t, mode)
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	reference := filepath.Join(dir, "confirmed.revision")
	projection, err := json.Marshal(confirmedIssuerReference(f.doc, f.doc.Revision))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(reference, projection, 0600))
	for _, socket := range f.listeners {
		require.NoError(t, socket.Close())
	}
	configFile := filepath.Join(t.TempDir(), "ca.json")
	require.NoError(t, f.cfg.Save(configFile))
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	client := newTransitionClient(t, f.cfg, pool, f.signer)
	var previous observedLeaf
	for cycle := 0; cycle < 2; cycle++ {
		args := []string{configFile, "--issuer-runtime=" + f.filename, "--quiet"}
		if cycle == 0 {
			args = append(args, "--initialize-local-store")
		} else if runtime.GOOS == "windows" {
			// The file itself has a private ACL, but the issuer endpoint
			// requires directory ownership checks unavailable on Windows.
			// Explicit restore must fail. A separate ordinary restart must
			// still issue from the same revision after this refusal.
			raw, err := maintenancecli.ReadOwnerOnlyFile(reference, len(projection))
			require.NoError(t, err)
			require.Equal(t, projection, raw)
			require.ErrorIs(t, localEndpoint(reference), ErrIssuerServiceFile)
			require.ErrorIs(t, checkIndependentReference(reference, f.filename+".revision",
				confirmedIssuerReference(f.doc, f.doc.Revision)), errIssuerFreshness)
			restore, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			cmd := exec.CommandContext(restore, binary, append(args, "--issuer-restore-reference="+reference)...)
			output, err := cmd.Output()
			cancel()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			require.Equal(t, 1, exit.ExitCode())
			require.Empty(t, output)
			require.Equal(t, errIssuerFreshness.Error(), strings.TrimSpace(string(exit.Stderr)))
		} else {
			args = append(args, "--issuer-restore-reference="+reference)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Stdin = strings.NewReader("")
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		require.NoError(t, cmd.Start())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		stop := sync.OnceFunc(func() {
			cancel()
			<-done
			require.NotContains(t, output.String(), f.cfg.Password)
		})
		t.Cleanup(stop)
		deadline := time.Now().Add(300 * time.Second)
		for {
			select {
			case err := <-done:
				done <- err
				require.NotContains(t, output.String(), f.cfg.Password)
				t.Fatalf("server exited before readiness: %v: %s", err, output.String())
			default:
			}
			response, err := client.http.Get("https://" + f.cfg.Address + "/health")
			if err == nil {
				_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				require.NoError(t, readErr)
				require.NoError(t, response.Body.Close())
				if response.StatusCode == http.StatusOK {
					break
				}
			}
			require.True(t, time.Now().Before(deadline), "server readiness supervision expired")
			time.Sleep(100 * time.Millisecond)
		}
		leaf := client.issue(t, "command.example", false, f.generation, http.StatusCreated)
		require.NoError(t, leaf.cert.CheckSignatureFrom(leaf.issuer))
		client.issue(t, "denied.example", true, f.generation, http.StatusForbidden)
		if cycle > 0 {
			require.Equal(t, previous.issuer.Raw, leaf.issuer.Raw)
			require.NotEqual(t, previous.cert.SerialNumber, leaf.cert.SerialNumber)
		}
		previous = leaf
		// A real process exit precedes reopening. No operation is replayed.
		stop()
		client.http.CloseIdleConnections()
		store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
		require.NoError(t, err)
		head, err := store.CurrentRevision()
		require.NoError(t, err)
		require.Equal(t, f.doc.Revision, head)
		require.NoError(t, store.Close())
	}
}

func TestIssuerServerCommandRefusals(t *testing.T) {
	binary := issuerCommandBinary(t)
	f := issuerFileSetup(t, false)
	configFile := filepath.Join(t.TempDir(), "ca.json")
	require.NoError(t, f.cfg.Save(configFile))
	for _, name := range []string{"missing-runtime", "stale-revision", "missing-password", "missing-reference", "reference-without-runtime"} {
		t.Run(name, func(t *testing.T) {
			selected := f.doc
			selected.Sources = append([]IssuerSourceFile(nil), f.doc.Sources...)
			args := []string{configFile, "--initialize-local-store", "--quiet"}
			if name == "missing-reference" || name == "reference-without-runtime" {
				args = append(args, "--issuer-restore-reference="+f.filename+".missing")
			}
			if name != "missing-runtime" && name != "reference-without-runtime" {
				args = append(args, "--issuer-runtime="+f.filename)
			}
			if name == "stale-revision" {
				selected.Revision.Number++
			}
			if name == "missing-password" {
				key := *selected.Sources[0].Local
				key.PasswordFile = filepath.Join(t.TempDir(), "absent")
				selected.Sources[0].Local = &key
			}
			writeIssuerDocument(t, f.filename, selected)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, args...)
			cmd.Stdin = strings.NewReader("")
			out, err := cmd.CombinedOutput()
			require.Error(t, err)
			require.NoError(t, ctx.Err())
			require.NotContains(t, string(out), f.cfg.Password)
			_, err = os.Stat(f.cfg.DB.DataSource)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
