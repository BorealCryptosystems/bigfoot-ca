// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func slhOnlineGuardContext(t *testing.T, profile slhdsa.Profile,
	passwordPath, setFilePath string, maxBytes int64,
) *cli.Context {
	t.Helper()
	app := cli.NewApp()
	global := flag.NewFlagSet("global", flag.ContinueOnError)
	global.Int64("slh-max-bytes", 0, "")
	if err := global.Set("slh-max-bytes", strconv.FormatInt(maxBytes, 10)); err != nil {
		t.Fatal(err)
	}
	parent := cli.NewContext(app, global, nil)
	local := flag.NewFlagSet("certificate", flag.ContinueOnError)
	local.String("kty", "", "")
	local.String("ca-root", "", "")
	local.String("password-file", "", "")
	local.String("set-file", "", "")
	local.Var(new(cli.StringSlice), "set", "")
	local.Bool("force", false, "")
	for name, value := range map[string]string{
		"kty":           profile.String(),
		"password-file": passwordPath,
		"set-file":      setFilePath,
		"force":         "true",
	} {
		if err := local.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	return cli.NewContext(app, local, parent)
}

func slhOnlineTestPassword(t *testing.T, folder string) (string, []byte) {
	t.Helper()
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	password := []byte(hex.EncodeToString(random))
	clear(random)
	path := filepath.Join(folder, "password")
	if err := os.WriteFile(path, password, 0o600); err != nil {
		clear(password)
		t.Fatal(err)
	}
	return path, password
}

func TestSLHOnlineInputLimits(t *testing.T) {
	folder := t.TempDir()
	passwordPath, password := slhOnlineTestPassword(t, folder)
	defer clear(password)
	read, err := slhReadPassword(passwordPath, int64(len(password)))
	if err != nil || !bytes.Equal(read, password) {
		t.Fatal("password at the byte limit was not accepted")
	}
	clear(read)
	if _, err := slhReadPassword(passwordPath, int64(len(password)-1)); err == nil {
		t.Fatal("password above the byte limit was accepted")
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	setFile := filepath.Join(folder, "set.json")
	if err := os.WriteFile(setFile, []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := slhOnlineGuardContext(t, profile, passwordPath, setFile, 8)
	data, err := slhOnlineTemplateData(ctx, 7)
	if err != nil || string(data) != `{"x":1}` {
		t.Fatal("template data at the byte limit was not accepted")
	}
	if err := os.WriteFile(setFile, []byte(`{"x":12}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := slhOnlineTemplateData(ctx, 7); err == nil {
		t.Fatal("template data above the byte limit was accepted")
	}
	ctx = slhOnlineGuardContext(t, profile, passwordPath, "", 8)
	if err := ctx.Set("set", "x=12345"); err != nil {
		t.Fatal(err)
	}
	if _, err := slhOnlineTemplateData(ctx, 8); err == nil {
		t.Fatal("serialized inline template data above the limit was accepted")
	}
}

// Use a real, independent anchor so that the mandatory trust preflight
// succeeds before these tests reach the file guards.
const guardInputLimit = 4096

func guardedSLHRequest(t *testing.T, profile slhdsa.Profile, passwordPath, setFile string) *cli.Context {
	t.Helper()
	issuer, err := minica.New()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "anchor.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Root.Raw})
	if len(encoded) > guardInputLimit {
		t.Fatal("test anchor exceeds the guard budget")
	}
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := slhOnlineGuardContext(t, profile, passwordPath, setFile, guardInputLimit)
	if err := ctx.Set("ca-root", path); err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestIssueSLHCertificateRejectsOversizedInputsBeforeFlow(t *testing.T) {
	folder := t.TempDir()
	passwordPath, password := slhOnlineTestPassword(t, folder)
	defer clear(password)
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(folder, "issued.crt")
	keyPath := filepath.Join(folder, "issued.key")
	ctx := guardedSLHRequest(t, profile, passwordPath, "")
	oversized := bytes.Repeat(password, guardInputLimit/len(password)+1)[:guardInputLimit+1]
	defer clear(oversized)
	if err := os.WriteFile(passwordPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := issueSLHCertificate(ctx, nil, "", "", nil, certPath, keyPath); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatal("oversized password was not refused before certificate flow")
	}
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	setFile := filepath.Join(folder, "set.json")
	if err := os.WriteFile(setFile, []byte(`{"x":"`+strings.Repeat("a", guardInputLimit-7)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx = guardedSLHRequest(t, profile, passwordPath, setFile)
	if err := issueSLHCertificate(ctx, nil, "", "", nil, certPath, keyPath); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatal("oversized template data was not refused before certificate flow")
	}
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("refused input created a certificate or key output")
		}
	}
}

func TestIssueSLHCertificateRejectsAliasedOutputs(t *testing.T) {
	folder := t.TempDir()
	real := filepath.Join(folder, "real")
	alias := filepath.Join(folder, "alias")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, alias); err != nil {
		var errno syscall.Errno
		if runtime.GOOS == "windows" && errors.As(err, &errno) && errno == syscall.Errno(1314) {
			t.Skipf("symlink creation requires permission: %v", err)
		}
		t.Fatal(err)
	}
	passwordPath, password := slhOnlineTestPassword(t, folder)
	defer clear(password)
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	ctx := guardedSLHRequest(t, profile, passwordPath, "")
	certPath := filepath.Join(real, "output")
	keyPath := filepath.Join(alias, "output")
	if err := issueSLHCertificate(ctx, nil, "", "", nil, certPath, keyPath); err == nil ||
		!strings.Contains(err.Error(), "paths must differ") {
		t.Fatal("aliased certificate and key outputs were not refused")
	}
	if _, err := os.Stat(certPath); !os.IsNotExist(err) {
		t.Fatal("aliased output was written")
	}
	missingPassword := filepath.Join(alias, "new-password")
	certPath = filepath.Join(real, "new-password")
	keyPath = filepath.Join(real, "new-key")
	ctx = guardedSLHRequest(t, profile, missingPassword, "")
	if err := issueSLHCertificate(ctx, nil, "", "", nil, certPath, keyPath); err == nil ||
		!strings.Contains(err.Error(), "separate --password-file") {
		t.Fatal("aliased password and certificate paths were not refused")
	}
	if _, err := os.Stat(certPath); !os.IsNotExist(err) {
		t.Fatal("aliased password output was written")
	}
}
