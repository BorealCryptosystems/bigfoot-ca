// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestOrderedCertificateBundle(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	save := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var issuer *x509.Certificate
	var signer ed25519.PrivateKey
	issue := func(id int64, cn string, ca bool) []byte {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(id), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if !ca {
			tpl.KeyUsage = x509.KeyUsageDigitalSignature
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		if issuer == nil {
			issuer = tpl
			signer = key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	anchor := issue(1, "A", true)
	parent := issue(2, "B", true)
	leaf := issue(3, "C", false)
	parents := bytes.Join([][]byte{parent, anchor}, nil)
	whole := bytes.Join([][]byte{leaf, parents}, nil)
	leafPath := save("leaf", leaf)
	anchorPath := save("root", anchor)
	run := func(cmd cli.Command, args ...string) error {
		t.Helper()
		app := cli.NewApp()
		app.Commands = []cli.Command{cmd}
		app.ExitErrHandler = func(*cli.Context, error) {}
		return app.Run(append([]string{"certificate", cmd.Name}, args...))
	}
	t.Run("ordered DER", func(t *testing.T) {
		out := filepath.Join(root, "all")
		if err := run(bundleCommand(), leafPath, save("parents", parents), out); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(data, whole) {
			t.Fatal("chain was truncated, reordered or changed")
		}
		if err := run(verifyCommand(), "--roots="+anchorPath, "--expected-eku=clientAuth", out); err != nil {
			t.Fatal(err)
		}
		if err := run(verifyCommand(), "--roots="+anchorPath, out); err == nil {
			t.Fatal("client-only leaf accepted for server authentication")
		}
	})
	t.Run("input aliases", func(t *testing.T) {
		ref := save("issuer-chain", parents)
		for _, path := range []string{leafPath, ref} {
			if err := run(bundleCommand(), "--force", leafPath, ref, path); err == nil {
				t.Fatal("replaced bundle input")
			}
		}
		data, err := os.ReadFile(leafPath)
		if err != nil || !bytes.Equal(data, leaf) {
			t.Fatal("changed leaf")
		}
		data, err = os.ReadFile(ref)
		if err != nil || !bytes.Equal(data, parents) {
			t.Fatal("changed issuer chain")
		}
	})
	for name, wrong := range map[string][]byte{
		"wrong issuer":        anchor,
		"duplicate issuer":    bytes.Join([][]byte{parent, parent}, nil),
		"extra object":        bytes.Join([][]byte{parent, []byte("-----BEGIN DATA-----\nYQ==\n-----END DATA-----\n")}, nil),
		"junk prefix":         bytes.Join([][]byte{[]byte("other\n"), parent}, nil),
		"trailing data":       bytes.Join([][]byte{parent, []byte("other")}, nil),
		"invalid first block": bytes.Join([][]byte{[]byte("-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----\n"), parent}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "output")
			if err := run(bundleCommand(), leafPath, save("invalid", wrong), out); err == nil {
				t.Fatal("accepted invalid issuer input")
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("created output on refusal")
			}
		})
	}
	for _, cmd := range []cli.Command{inspectCommand(), verifyCommand()} {
		t.Run(cmd.Name+" malformed chain", func(t *testing.T) {
			args := []string{"--roots=" + anchorPath, "--expected-eku=clientAuth"}
			if cmd.Name == "inspect" {
				args = []string{"--bundle", "--format=pem"}
			}
			file := save("invalid-chain", append(bytes.Clone(whole), []byte("-----BEGIN DATA-----\nYQ==\n-----END DATA-----\n")...))
			if err := run(cmd, append(args, file)...); err == nil {
				t.Fatal("discarded unexpected object")
			}
		})
	}
}
