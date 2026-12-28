// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func runLocalKeys(t *testing.T, writer io.Writer, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer, app.ErrWriter = &output, &output
	if writer != nil {
		app.Writer = writer
	}
	for _, c := range command.Retrieve() {
		if c.Name == "ca" {
			app.Commands = []cli.Command{c}
		}
	}
	require.Len(t, app.Commands, 1)
	err := app.Run(append([]string{"bigfoot", "ca", "keys"}, args...))
	return output.String(), err
}

func keysBinaryRunner(t *testing.T) func(*testing.T, ...string) (string, error) {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("real CLI requires BIGFOOT_CLI_BIN")
	}
	return func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append([]string{"ca", "keys"}, args...)...)
		raw, err := cmd.CombinedOutput()
		require.NoError(t, ctx.Err())
		return string(raw), err
	}
}

func exerciseCAKeyInspection(t *testing.T, f issuerLocalFixture, run func(*testing.T, ...string) (string, error)) {
	t.Helper()
	_, err := runIssuerLocal(t, nil, f.trust()...)
	require.NoError(t, err)
	_, err = runIssuerLocal(t, nil, f.importArgs()...)
	require.NoError(t, err)
	certFile := f.write(t, f.issuer)
	args := append([]string{"inspect-ca", certFile, "--json"}, f.flags()...)
	out, err := run(t, args...)
	require.NoError(t, err, out)
	var before caKeyInspection
	require.NoError(t, json.Unmarshal([]byte(out), &before))
	cert, err := x509.ParseCertificate(f.issuer)
	require.NoError(t, err)
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.Equal(t, f.cfg.Site.Authority.String(), before.Authority)
	require.Equal(t, "ca", before.Role)
	require.Equal(t, inventoryHex(key.Digest()), before.Key)
	require.Equal(t, f.cfg.Epoch, before.Epoch)
	require.Equal(t, f.cfg.Revision, before.Revision)
	require.Zero(t, before.KeyVersion)
	require.False(t, before.Blocked)
	require.Len(t, before.Components, len(key.Components()))
	s, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	d := registry.CompromiseDeclaration{
		ID: uuid.New(), Authority: f.cfg.Site.Authority, Epoch: f.cfg.Epoch,
		Revision: f.cfg.Revision, Key: key.Digest(),
		Actor: sha256.Sum256([]byte("protected synthetic actor")),
		Proof: sha256.Sum256([]byte("protected synthetic evidence")),
		At:    time.Now().UTC().Truncate(time.Second),
	}
	if len(key.Components()) > 0 {
		d.Component = key.Components()[0].Digest()
	}
	require.NoError(t, s.RecordRevocation(registry.RevocationRequest{CAKey: &registry.CAKeyRevocation{ID: d.ID, SPKI: key.RawDER(), Key: d.Key, Version: d.KeyVersion}, Authority: d.Authority, Epoch: d.Epoch, Revision: d.Revision, Reason: 2, At: d.At, Actor: d.Actor, Proof: d.Proof, Component: d.Component}))
	require.NoError(t, s.Close())
	// Both CLI invocations reopen the store; no signer credentials are supplied.
	out, err = run(t, args...)
	require.NoError(t, err, out)
	var after caKeyInspection
	require.NoError(t, json.Unmarshal([]byte(out), &after))
	require.True(t, after.Blocked)
	require.Equal(t, uint64(1), after.KeyVersion)
	out, err = run(t, append([]string{"ca-revocation", d.ID.String(), "--json"}, f.flags()...)...)
	require.NoError(t, err, out)
	var record caRevocationView
	require.NoError(t, json.Unmarshal([]byte(out), &record))
	require.Equal(t, d.ID.String(), record.ID)
	require.Equal(t, "local-ca", record.Source)
	require.Equal(t, before.Key, record.Key)
	require.Equal(t, d.At, record.At)
	require.Equal(t, uint64(1), record.Version)
	require.NotContains(t, strings.ToLower(out), "actor")
	require.NotContains(t, strings.ToLower(out), "proof")
	require.NotContains(t, out, inventoryHex(d.Actor))
	require.NotContains(t, out, inventoryHex(d.Proof))
	if d.Component != (registry.Digest{}) {
		require.Equal(t, inventoryHex(d.Component), record.Component)
	}
	for _, name := range []string{"inspect-ca", "ca-revocation"} {
		target := certFile
		if name == "ca-revocation" {
			target = d.ID.String()
		}
		out, err = run(t, append([]string{name, target}, f.flags()...)...)
		require.NoError(t, err, out)
		require.Contains(t, out, before.Key)
		require.NotContains(t, strings.ToLower(out), "actor")
		require.NotContains(t, out, inventoryHex(d.Actor))
		require.NotContains(t, out, inventoryHex(d.Proof))
		_, err = runLocalKeys(t, issuerBrokenOutput{}, append([]string{name, target}, f.flags()...)...)
		require.ErrorIs(t, err, io.ErrClosedPipe)
		_, err = runLocalKeys(t, issuerBrokenOutput{}, append([]string{name, target, "--json"}, f.flags()...)...)
		require.ErrorIs(t, err, io.ErrClosedPipe)
	}
	_, err = run(t, append([]string{"ca-revocation", uuid.NewString()}, f.flags()...)...)
	require.Error(t, err, "unknown incident cannot become a negative assertion")
}

func TestCAKeyInspectionCommands(t *testing.T) {
	exerciseCAKeyInspection(t, newIssuerLocalFixture(t), func(t *testing.T, args ...string) (string, error) {
		return runLocalKeys(t, nil, args...)
	})
}

func TestCAKeyInspectionBinary(t *testing.T) {
	exerciseCAKeyInspection(t, newIssuerLocalFixture(t), keysBinaryRunner(t))
}

func TestCAKeyInspectionRefusals(t *testing.T) {
	f, _ := issuerImportedFixture(t)
	foreign := newIssuerLocalFixture(t)
	certFile := f.write(t, f.issuer)
	for _, args := range [][]string{
		{"inspect-ca"},
		{"inspect-ca", certFile},
		append([]string{"inspect-ca", certFile, "extra"}, f.flags()...),
		append([]string{"inspect-ca", foreign.anchorFile}, f.flags()...),
		append([]string{"inspect-ca", f.chainFile}, f.flags()...),
		append([]string{"inspect-ca", f.config}, f.flags()...),
		append([]string{"ca-revocation", "not-an-id"}, f.flags()...),
		append([]string{"ca-revocation", uuid.Nil.String()}, f.flags()...),
		append([]string{"ca-revocation", strings.ToUpper(uuid.NewString())}, f.flags()...),
		append([]string{"ca-revocation", uuid.NewString(), "extra"}, f.flags()...),
		{"inspect-ca", certFile, "--offline", "--registry-dir", f.dir, "--registry-config", foreign.config},
	} {
		_, err := runLocalKeys(t, nil, args...)
		require.Error(t, err)
	}
	s, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(f.issuer)
	require.NoError(t, err)
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	status, err := s.CAKeyStatus(key)
	require.NoError(t, err)
	require.False(t, status.Blocked)
	require.Zero(t, status.Version)
	require.NoError(t, s.Close())
}
