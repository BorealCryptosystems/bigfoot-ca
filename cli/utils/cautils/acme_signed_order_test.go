// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/urfave/cli"
)

func TestSignedACMEOrderPaths(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "leaf.crt")
	key := filepath.Join(dir, "leaf.key")
	account := filepath.Join(dir, "account.jwe")
	for _, tc := range []struct {
		name, cred, ref string
		allow           bool
	}{
		{"default", account, "", true},
		{"missing-account", "", "", false},
		{"account-is-key", key, "", false},
		{"account-is-certificate", cert, "", false},
		{"reference-is-key", account, key, false},
		{"reference-is-account", account, account, false},
		{"reference-is-certificate", account, cert, false},
		{"missing-directory", account, filepath.Join(dir, "missing", "leaf.order"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := flag.NewFlagSet("certificate", flag.ContinueOnError)
			set.String("acme-account-file", tc.cred, "")
			set.String("order-file", tc.ref, "")
			if err := set.Parse([]string{"subject", cert, key}); err != nil {
				t.Fatal(err)
			}
			ref, err := SignedACMEOrderFile(cli.NewContext(cli.NewApp(), set, nil))
			if tc.allow {
				if err != nil || ref != cert+".order" {
					t.Fatalf("invalid default reference: %v", err)
				}
			} else if err == nil {
				t.Fatal("unsafe or missing account or order path accepted")
			}
		})
	}
}

func TestSignedACMEOrderUncertainty(t *testing.T) {
	const directory = "https://ca.example.test/acme/prov/directory"
	const ref = "https://ca.example.test/acme/prov/order/example"
	dir := t.TempDir()
	for _, candidate := range []string{"", "https://ca.example.test/acme/other/order/example", "https://other.example.test/acme/prov/order/example", ref + "?token=forbidden", ref + "/finalize"} {
		path := filepath.Join(dir, "invalid.order")
		_, err := saveACMEOrderReference(path, directory, nil, &ca.ACMEOrderCreationUncertainError{OrderURL: candidate})
		if err == nil || strings.Contains(err.Error(), "https://") {
			t.Fatal("invalid order URL exposed")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("wrote an unverified order URL")
		}
	}
	path := filepath.Join(dir, "valid.order")
	_, err := saveACMEOrderReference(path, directory, nil, &ca.ACMEOrderCreationUncertainError{OrderURL: ref})
	if err == nil || !strings.Contains(err.Error(), "valid.order") || strings.Contains(err.Error(), ref) {
		t.Fatal("uncertainty lost or protected URL exposed")
	}
	order := &acme.Order{ID: ref + "2", FinalizeURL: ref + "2/finalize"}
	if _, err := saveACMEOrderReference(path, directory, order, nil); err == nil {
		t.Fatal("overwrote an existing reference")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != ref+"\n" {
		t.Fatal("original verified reference lost")
	}
}
