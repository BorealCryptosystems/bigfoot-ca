// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func TestDecodeMTCBundle(t *testing.T) {
	id := []byte{0x81, 0xfd, 0x59, 1}
	trust := mtccert.Trust{
		Mode: mtccert.TrustDirectKey, CAID: id,
		Limits: mtccert.Limits{MaxCertificateBytes: 1024},
	}
	properties, err := transport.CertificatePropertiesPEM(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := []byte{0x30, 0x01, 0x00}
	certificate := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: leaf,
	})
	bundle := append(bytes.Clone(properties), certificate...)
	got, err := decodeMTCBundle(bundle, trust)
	if err != nil || !bytes.Equal(got, leaf) {
		t.Fatalf("valid property bundle: %x, %v", got, err)
	}
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{name: "wrong anchor", input: append(bytes.Clone(properties), certificate...)},
		{name: "properties after leaf", input: append(bytes.Clone(certificate), properties...)},
		{name: "untrusted chain", input: append(bytes.Clone(bundle), certificate...)},
		{name: "extraneous text", input: append([]byte("junk"), bundle...)},
		{name: "oversized DER", input: bytes.Repeat([]byte{0x30}, 1025)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "wrong anchor" {
				trust.CAID = []byte{3}
				defer func() { trust.CAID = id }()
			}
			if _, err := decodeMTCBundle(tc.input, trust); err == nil {
				t.Fatal("invalid MTC bundle accepted")
			}
		})
	}
}

func TestReadBoundedMTCFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate.pem")
	if err := os.WriteFile(path, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedMTCFile(path, 4); err == nil {
		t.Fatal("oversized file accepted")
	}
	got, err := readBoundedMTCFile(path, 5)
	if err != nil || string(got) != "12345" {
		t.Fatalf("bounded read: %q, %v", got, err)
	}
}
