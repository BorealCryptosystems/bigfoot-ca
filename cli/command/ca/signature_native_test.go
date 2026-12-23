// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func exerciseNativeMixedLifecycle(t *testing.T, url, service, root, cert, key, pass, authorityID, provisionerID string) {
	t.Helper()
	dir := t.TempDir()
	run := func(action string, options ...string) error {
		app := cli.NewApp()
		app.Commands = []cli.Command{renewCertificateCommand(), rekeyCertificateCommand()}
		args := []string{"bigfoot", action, "--ca-url=" + url, "--root=" + service, "--ca-root=" + root,
			"--password-file=" + pass, "--authority-id=" + authorityID, "--provisioner-id=" + provisionerID}
		args = append(args, options...)
		return app.Run(append(args, cert, key))
	}
	limits := utils.SLHDERLimits(utils.DefaultSLHMaxBytes)
	read := func(path string) *x509.Certificate {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("missing leaf")
		}
		leaf, err := composite.ParseMixedCertificate(block.Bytes, limits)
		if err != nil || !composite.HasRFC10073CertificateSignature(block.Bytes) {
			t.Fatalf("missing composite signature: %v", err)
		}
		return leaf
	}
	original := read(cert)
	renewed := filepath.Join(dir, "renewed.pem")
	if err := run("renew", "--out="+renewed); err != nil {
		t.Fatalf("proof renew: %v", err)
	}
	next := read(renewed)
	if !bytes.Equal(next.RawSubjectPublicKeyInfo, original.RawSubjectPublicKeyInfo) || next.SerialNumber.Cmp(original.SerialNumber) == 0 {
		t.Fatal("renewal changed the key or retained the serial")
	}
	out := filepath.Join(dir, "replacement.pem")
	options := []string{"--out-cert=" + out, "--out-key=" + filepath.Join(dir, "replacement.key")}
	if err := run("rekey", options...); err != nil {
		t.Fatalf("proof rekey: %v", err)
	}
	if err := run("rekey", options...); err == nil {
		t.Fatal("existing key and certificate outputs were accepted")
	}
	updated := read(out)
	if bytes.Equal(updated.RawSubjectPublicKeyInfo, original.RawSubjectPublicKeyInfo) || updated.SerialNumber.Cmp(original.SerialNumber) == 0 {
		t.Fatal("rekey retained the key or serial")
	}
	provisionerID += ".foreign"
	refused := filepath.Join(dir, "refused.pem")
	if err := run("renew", "--out="+refused); err == nil {
		t.Fatal("foreign proof identity allowed")
	}
	uncertainKey := filepath.Join(dir, "retained.key")
	if err := run("rekey", "--out-cert="+refused, "--out-key="+uncertainKey); err == nil {
		t.Fatal("foreign rekey identity allowed")
	}
	saved, err := os.ReadFile(uncertainKey)
	if err != nil || !bytes.Contains(saved, []byte("ENCRYPTED")) {
		t.Fatal("encrypted replacement key was not retained")
	}
	if _, err := os.Lstat(refused); !os.IsNotExist(err) {
		t.Fatal("foreign proof wrote a certificate")
	}
}
