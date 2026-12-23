// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/crypto/key"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

func invokeProfile(t *testing.T, wantSuccess bool, args ...string) []byte {
	t.Helper()
	app := cli.NewApp()
	app.Name = "crypto"
	app.Commands = []cli.Command{createKeyPairCommand(), key.Command()}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	save := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = save }()
	stdout := make(chan []byte, 1)
	go func() {
		b, err := io.ReadAll(r)
		if err != nil {
			t.Error(err)
		}
		stdout <- b
	}()
	runErr := app.Run(append([]string{"crypto"}, args...))
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	b := <-stdout
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if (runErr == nil) != wantSuccess {
		t.Fatalf("unexpected success=%v on %s, error %v", runErr == nil, args[0], runErr)
	}
	return b
}

func TestLocalProfileCommands(t *testing.T) {
	type operation struct {
		name string
		kem  bool
	}
	cases := []operation{{"ML-KEM-512", true}, {"ML-KEM-768", true}, {"ML-KEM-1024", true}}
	for _, profile := range compositekem.Profiles() {
		if profile.Available() {
			cases = append(cases, operation{string(profile), true})
		}
	}
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			continue
		}
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, operation{name, false})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(s string) string { return filepath.Join(dir, s) }
			pass, pub, priv := path("password"), path("public.pem"), path("private.pem")
			if err := os.WriteFile(pass, []byte(rand.Text()), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(args ...string) []byte { return invokeProfile(t, true, args...) }
			reject := func(args ...string) { invokeProfile(t, false, args...) }
			read := func(p string) []byte {
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			reject("keypair", "--kty", tc.name, "--insecure", "--no-password", pub, priv)
			run("keypair", "--kty", tc.name, "--password-file", pass, pub, priv)
			reject("keypair", "--kty", tc.name, "--password-file", pass, pub, priv)
			block, rest := pem.Decode(read(priv))
			if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(rest) != 0 {
				t.Fatal("private key is not protected")
			}
			info, err := os.Stat(priv)
			if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
				t.Fatal("private permissions")
			}
			got := run("key", "public", "--password-file", pass, priv)
			if !bytes.Equal(got, read(pub)) {
				t.Fatal("public output mismatch")
			}
			report := run("key", "inspect", "--password-file", pass, priv)
			if !bytes.Contains(report, []byte(tc.name)) || bytes.Contains(report, []byte("PRIVATE KEY")) {
				t.Fatal("invalid metadata")
			}
			if !bytes.Equal(run("key", "fingerprint", pub), run("key", "fingerprint", "--password-file", pass, priv)) {
				t.Fatal("fingerprint mismatch")
			}
			wrapped := path("key.der")
			run("key", "format", "--der", "--out", wrapped, pub)
			if !bytes.Equal(run("key", "format", "--pem", wrapped), read(pub)) {
				t.Fatal("SPKI representation mismatch")
			}
			reject("key", "format", "--ssh", pub)
			reject("key", "format", "--jwk", pub)
			reject("key", "format", "--password-file", pass, "--insecure", "--no-password", priv)
			secret, ct, other := path("ss1"), path("ct"), path("ss2")
			if tc.kem {
				if len(run("key", "encapsulate", "--secret-out", secret, wrapped, ct)) > 0 {
					t.Fatal("secret output to stdout")
				}
				defer clearSecret(t, secret)
				reject("key", "encapsulate", "--secret-out", secret, pub, path("again"))
				reject("key", "encapsulate", "--secret-out", "-", pub, path("again"))
				reject("key", "sign", "--key", priv, "--password-file", pass, ct)
				der := path("encrypted.der")
				run("key", "format", "--password-file", pass, "--der", "--out", der, priv)
				if !bytes.Equal(read(der), block.Bytes) {
					t.Fatal("private envelope changed")
				}
				if len(run("key", "decapsulate", "--password-file", pass, "--secret-out", other, der, ct)) > 0 {
					t.Fatal("secret output to stdout")
				}
				defer clearSecret(t, other)
				a, b := read(secret), read(other)
				defer clear(a)
				defer clear(b)
				if len(a) != 32 || !bytes.Equal(a, b) {
					t.Fatal("shared secret mismatch")
				}
				reject("key", "decapsulate", "--password-file", pass, "--secret-out", path("bad"), priv, pass)
				return
			}
			reject("key", "encapsulate", "--secret-out", secret, pub, ct)
			reject("key", "format", "--password-file", pass, "--out", path("copy"), priv)
			sig := strings.TrimSpace(string(run("key", "sign", "--key", priv, "--password-file", pass, pub)))
			run("key", "verify", "--key", pub, "--signature", sig, pub)
			decoded, err := base64.StdEncoding.DecodeString(sig)
			if err != nil {
				t.Fatal(err)
			}
			for _, idx := range []int{0, len(decoded) - 1} {
				corrupt := bytes.Clone(decoded)
				corrupt[idx] ^= 1
				reject("key", "verify", "--key", pub, "--signature", base64.StdEncoding.EncodeToString(corrupt), pub)
			}
		})
	}
}

func clearSecret(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Error(err)
	}
}

func TestAllProfileNames(t *testing.T) {
	for _, p := range composite.Profiles() {
		name, err := p.Name()
		if err != nil {
			t.Fatal(err)
		}
		if v, err := composite.ProfileFromName(name); err != nil || v != p {
			t.Fatal("wrong signature profile")
		}
	}
}
