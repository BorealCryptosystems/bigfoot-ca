// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

func TestKEMLifecycleOrderPayloadPreservesIdentifiers(t *testing.T) {
	old := &x509.Certificate{
		DNSNames:    []string{"service.example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	payload, err := kemLifecycleOrderPayload(old, []byte{1, 2, 3}, "AQID.Kg")
	if err != nil {
		t.Fatal(err)
	}
	var order acmeapi.NewOrderRequest
	if err := json.Unmarshal(payload, &order); err != nil ||
		len(order.Identifiers) != 3 || order.PopKey == "" ||
		order.Replaces == nil || *order.Replaces != "AQID.Kg" {
		t.Fatalf("ML-KEM lifecycle order lost identifiers or PoP: %v", err)
	}
	payload, err = kemLifecycleOrderPayload(old, []byte{1, 2, 3}, "")
	if err != nil || strings.Contains(string(payload), `"replaces"`) {
		t.Fatalf("unannounced ARI replacement was serialized: %s, %v", payload, err)
	}
	old.NotAfter = time.Now().Add(-time.Hour)
	payload, err = kemLifecycleOrderPayload(old, []byte{1, 2, 3}, "AQID.Kg")
	if err != nil || !strings.Contains(string(payload), `"replaces":"AQID.Kg"`) {
		t.Fatalf("expired predecessor replacement was lost: %s, %v", payload, err)
	}
	old.EmailAddresses = []string{"person@example.test"}
	if _, err := kemLifecycleOrderPayload(old, []byte{1}, ""); err == nil {
		t.Fatal("unsupported email SAN was silently dropped")
	}
	old.EmailAddresses = nil
	old.DNSNames = nil
	old.IPAddresses = nil
	if _, err := kemLifecycleOrderPayload(old, []byte{1}, ""); err == nil {
		t.Fatal("order without an ACME identifier was accepted")
	}
}

func TestVerifyKEMOrderReplacement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		order    *acme.Order
		expected string
		wantErr  bool
	}{
		{name: "matching pending", order: &acme.Order{Status: acme.StatusPending, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "matching ready", order: &acme.Order{Status: acme.StatusReady, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "matching valid", order: &acme.Order{Status: acme.StatusValid, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "missing", order: &acme.Order{}, expected: "AQID.Kg", wantErr: true},
		{name: "different", order: &acme.Order{Replaces: "AQID.Kw"}, expected: "AQID.Kg", wantErr: true},
		{name: "unexpected", order: &acme.Order{Replaces: "AQID.Kg"}, wantErr: true},
		{name: "nil", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyKEMOrderReplacement(tc.order, tc.expected)
			if (err != nil) != tc.wantErr {
				t.Fatalf("replacement verification = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}

func TestKEMLifecycleRefusesOutputCollisionBeforeNetwork(t *testing.T) {
	directory := t.TempDir()
	certificate := filepath.Join(directory, "old.crt")
	key := filepath.Join(directory, "old.key")
	account := filepath.Join(directory, "account.jwe")
	password := filepath.Join(directory, "password.txt")
	root := filepath.Join(directory, "root.crt")
	flags := flag.NewFlagSet("kem-lifecycle", flag.ContinueOnError)
	flags.String("acme", "https://ca.example.test/acme/directory", "")
	flags.String("acme-account-file", account, "")
	flags.String("acme-account-password-file", "", "")
	flags.String("password-file", password, "")
	flags.String("ca-root", root, "")
	flags.String("root", "", "")
	flags.String("webroot", directory, "")
	flags.String("kms", "", "")
	flags.String("token", "", "")
	flags.String("private-key", "", "")
	flags.Bool("offline", false, "")
	flags.Bool("daemon", false, "")
	flags.Bool("standalone", false, "")
	flags.Bool("force", false, "")
	flags.String("exec", "", "")
	flags.String("expires-in", "", "")
	if err := flags.Parse([]string{certificate, key}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), flags, nil)
	if err := KEMCertificateLifecycle(ctx, "rekey", certificate, key,
		account, filepath.Join(directory, "new.key")); err == nil ||
		!strings.Contains(err.Error(), "distinct key/account paths") {
		t.Fatalf("certificate output collision was not diagnosed: %v", err)
	}
	if err := KEMCertificateLifecycle(ctx, "rekey", certificate, key,
		filepath.Join(directory, "new.crt"), certificate); err == nil ||
		!strings.Contains(err.Error(), "distinct key/account paths") {
		t.Fatalf("key output collision was not diagnosed: %v", err)
	}
	if err := KEMCertificateLifecycle(ctx, "rekey", certificate, key,
		filepath.Join(directory, "new.crt"), key); err == nil ||
		!strings.Contains(err.Error(), "distinct key/account paths") {
		t.Fatalf("old private key alias was not diagnosed: %v", err)
	}
	if err := KEMCertificateLifecycle(ctx, "rekey", certificate, key,
		certificate, filepath.Join(directory, "new.key")); err == nil ||
		!strings.Contains(err.Error(), "distinct key/account paths") {
		t.Fatalf("old certificate alias was not diagnosed: %v", err)
	}
	if err := KEMCertificateLifecycle(ctx, "renew", certificate, key,
		certificate, ""); err == nil ||
		!strings.Contains(err.Error(), "distinct key/account paths") {
		t.Fatalf("in-place renewal was not diagnosed: %v", err)
	}
	existing := filepath.Join(directory, "unrelated.crt")
	if err := os.WriteFile(existing, []byte("unrelated certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := KEMCertificateLifecycle(ctx, "rekey", certificate, key,
		existing, filepath.Join(directory, "new.key")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing certificate was not refused before network: %v", err)
	}
	if err := flags.Set("exec", "reload-service"); err != nil {
		t.Fatal(err)
	}
	flagged := cli.NewContext(cli.NewApp(), flags, nil)
	if err := KEMCertificateLifecycle(flagged, "renew", certificate, key,
		filepath.Join(directory, "new.crt"), ""); err == nil ||
		!strings.Contains(err.Error(), "requires a single online ACME PoP order") {
		t.Fatalf("unsupported post-renew command was not diagnosed: %v", err)
	}
}
