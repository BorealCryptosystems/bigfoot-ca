//go:build linux && cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestClassicPKCS11CARequiresPinnedTokenManager(t *testing.T) {
	module := filepath.Join(t.TempDir(), "module.so")
	pin := filepath.Join(t.TempDir(), "pin")
	uri := "pkcs11:module-path=" + module + ";module-sha256=" +
		strings.Repeat("a", 64) + ";token=ca-test;sign-timeout=30s?pin-source=" + pin
	root := "pkcs11:id=01;object=root"
	issuer := "pkcs11:id=02;object=issuer"
	for _, tc := range []struct {
		name    string
		manager kmsapi.KeyManager
		kmsURI  string
		root    string
		issuer  string
		casType string
		wantErr bool
	}{
		{"valid contract", &pkcs11.PKCS11{}, uri, root, issuer, apiv1.SoftCAS, false},
		{"missing pinned KMS URI", &pkcs11.PKCS11{}, "", root, issuer, apiv1.SoftCAS, true},
		{"absent manager", nil, uri, root, issuer, apiv1.SoftCAS, true},
		{"software manager", &softkms.SoftKMS{}, uri, root, issuer, apiv1.SoftCAS, true},
		{"typed nil manager", (*pkcs11.PKCS11)(nil), uri, root, issuer, apiv1.SoftCAS, true},
		{"duplicate keys", &pkcs11.PKCS11{}, uri, root, root, apiv1.SoftCAS, true},
		{"invalid key URI", &pkcs11.PKCS11{}, uri, "pkcs11:object=root", issuer, apiv1.SoftCAS, true},
		{"inline PIN", &pkcs11.PKCS11{}, "pkcs11:module-path=" + module +
			";module-sha256=" + strings.Repeat("a", 64) +
			";token=ca-test;sign-timeout=30s?pin-value=", root, issuer, apiv1.SoftCAS, true},
		{"wrong CA type", &pkcs11.PKCS11{}, uri, root, issuer, apiv1.CloudCAS, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &PKI{
				casOptions: apiv1.Options{Type: tc.casType, KeyManager: tc.manager},
				options: &options{
					kmsURI: tc.kmsURI, rootKeyURI: tc.root,
					intermediateKeyURI: tc.issuer,
				},
			}
			algorithm, err := p.caSignatureAlgorithm()
			if (err != nil) != tc.wantErr {
				t.Fatalf("classic PKCS #11 CA contract: algorithm=%v error=%v", algorithm, err)
			}
			if !tc.wantErr && algorithm != kmsapi.UnspecifiedSignAlgorithm {
				t.Fatalf("classic CA algorithm = %v", algorithm)
			}
		})
	}
	t.Run("configured PKCS #11 without manager", func(t *testing.T) {
		p := &PKI{
			casOptions: apiv1.Options{Type: apiv1.SoftCAS},
			options:    &options{rootKeyURI: root, intermediateKeyURI: issuer},
		}
		WithKMS("pkcs11")(p)
		if _, err := p.caSignatureAlgorithm(); err == nil {
			t.Fatal("configured PKCS #11 without a pinned manager was accepted")
		}
	})
}
