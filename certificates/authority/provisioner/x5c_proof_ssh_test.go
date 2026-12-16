// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestX5CAuthorizeSSHSignWithVerifiedCertificate(t *testing.T) {
	provider, err := generateX5C(nil)
	if err != nil {
		t.Fatal(err)
	}
	certificates, err := pemutil.ReadCertificateBundle(
		"./testdata/certs/x5c-leaf.crt")
	if err != nil || len(certificates) == 0 {
		t.Fatalf("X5C certificate fixture is unavailable: %v", err)
	}
	input := X5CVerifiedSSHSignData{
		Leaf: certificates[0], Subject: "foo",
		SSH: &SignSSHOptions{
			CertType: SSHUserCert, KeyID: "foo",
			Principals: []string{"max", "mariano", "alan"},
		},
		TokenData: map[string]any{"operation": "sshSign"},
	}
	options, err := provider.AuthorizeSSHSignWithVerifiedCertificate(input)
	if err != nil || len(options) != 10 {
		t.Fatalf("verified X5C SSH options differ from inherited path: %d, %v",
			len(options), err)
	}
	for _, test := range []struct {
		name string
		edit func(*X5CVerifiedSSHSignData)
	}{
		{"missing SSH options", func(data *X5CVerifiedSSHSignData) {
			data.SSH = nil
		}},
		{"missing leaf", func(data *X5CVerifiedSSHSignData) {
			data.Leaf = nil
		}},
		{"leaf without digital signature", func(data *X5CVerifiedSSHSignData) {
			copy := *data.Leaf
			copy.KeyUsage = x509.KeyUsageKeyEncipherment
			data.Leaf = &copy
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := input
			test.edit(&changed)
			if _, err := provider.AuthorizeSSHSignWithVerifiedCertificate(changed); err == nil {
				t.Fatal("invalid X5C SSH proof context was accepted")
			}
		})
	}
}
