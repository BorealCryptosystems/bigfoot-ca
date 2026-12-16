// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestX5CAuthorizeSignWithVerifiedCertificate(t *testing.T) {
	provider, err := generateX5C(nil)
	if err != nil {
		t.Fatal(err)
	}
	rootBlock, _ := pem.Decode(provider.Roots)
	if rootBlock == nil {
		t.Fatal("X5C root fixture is invalid")
	}
	provider.rootDER = [][]byte{rootBlock.Bytes}
	certificates, err := pemutil.ReadCertificateBundle(
		"./testdata/certs/x5c-leaf.crt")
	if err != nil || len(certificates) == 0 {
		t.Fatalf("X5C certificate fixture is unavailable: %v", err)
	}
	roots := provider.ProofRootsDER()
	if len(roots) == 0 {
		t.Fatal("X5C proof roots are missing")
	}
	original := bytes.Clone(roots[0])
	roots[0][0] ^= 1
	if !bytes.Equal(provider.ProofRootsDER()[0], original) {
		t.Fatal("X5C proof roots alias provisioner configuration")
	}
	input := X5CVerifiedSignData{
		Leaf: certificates[0], Subject: "foo",
		SANs:                    []string{"foo", "max@smallstep.com"},
		ConfirmationFingerprint: "fingerprint",
		TokenData:               map[string]any{"operation": "sign"},
	}
	options, err := provider.AuthorizeSignWithVerifiedCertificate(
		NewContextWithMethod(context.Background(), SignMethod), input)
	if err != nil || len(options) != 11 {
		t.Fatalf("verified X5C SignOptions differ from legacy: %d, %v",
			len(options), err)
	}
	for _, option := range options {
		if fingerprint, ok := option.(csrFingerprintValidator); ok &&
			string(fingerprint) != "fingerprint" {
			t.Fatal("X5C CSR fingerprint was lost")
		}
	}
	for _, test := range []struct {
		name string
		edit func(*X5CVerifiedSignData)
	}{
		{"missing subject", func(data *X5CVerifiedSignData) {
			data.Subject = ""
		}},
		{"missing leaf", func(data *X5CVerifiedSignData) {
			data.Leaf = nil
		}},
		{"leaf without digital signature", func(data *X5CVerifiedSignData) {
			copy := *data.Leaf
			copy.KeyUsage = x509.KeyUsageKeyEncipherment
			data.Leaf = &copy
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := input
			test.edit(&changed)
			if _, err := provider.AuthorizeSignWithVerifiedCertificate(
				context.Background(), changed); err == nil {
				t.Fatal("invalid X5C v1 Sign context was accepted")
			}
		})
	}
}
