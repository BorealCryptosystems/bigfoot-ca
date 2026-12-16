// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func TestBundleParsingAndRefusals(t *testing.T) {
	trust := certificate.Trust{
		Mode:   certificate.TrustDirectKey,
		CAID:   []byte{0x2a},
		Limits: certificate.Limits{MaxCertificateBytes: 8},
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2}})
	properties, err := transport.CertificatePropertiesPEM(trust.CAID, nil)
	if err != nil {
		t.Fatal(err)
	}
	valid := append(bytes.Clone(properties), leaf...)
	if output, _, err := decodeBundle(valid, trust, trust.CAID); err != nil || !bytes.Equal(output, leaf) {
		t.Fatalf("valid MTC bundle rejected: %v", err)
	}
	pattern, err := transport.StandaloneGroupPattern(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	groupProperties, err := transport.CertificatePropertiesPEM(
		trust.CAID, [][]byte{pattern})
	if err != nil {
		t.Fatal(err)
	}
	_, groups, err := decodeBundle(append(groupProperties, leaf...),
		trust, trust.CAID)
	if err != nil || len(groups) != 1 || !bytes.Equal(groups[0], pattern) {
		t.Fatalf("MTC group properties lost: %x, %v", groups, err)
	}
	relativeProperties, err := transport.LandmarkPropertiesPEM(trust.CAID, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	relativeID, err := certificate.LandmarkTrustAnchorID(trust.CAID, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	relativePattern, err := transport.LandmarkGroupPattern(trust.CAID, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	_, relativeGroups, err := decodeBundle(
		append(relativeProperties, leaf...), trust, relativeID)
	if err != nil || len(relativeGroups) != 1 ||
		!bytes.Equal(relativeGroups[0], relativePattern) {
		t.Fatalf("landmark group properties lost: %x, %v", relativeGroups, err)
	}
	wrongProperties, err := transport.CertificatePropertiesPEM([]byte{0x2b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input []byte
	}{
		{name: "wrong anchor", input: append(wrongProperties, leaf...)},
		{name: "duplicate properties", input: append(bytes.Clone(valid), properties...)},
		{name: "unexpected block", input: pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: []byte{1}})},
		{name: "trailing text", input: append(bytes.Clone(valid), []byte("garbage")...)},
		{name: "extra chain", input: append(bytes.Clone(valid), leaf...)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := decodeBundle(test.input, trust, trust.CAID); err == nil {
				t.Fatal("malformed MTC bundle accepted")
			}
		})
	}
	if _, _, err := decodeBundle(valid, trust, []byte{0x2b}); err == nil {
		t.Fatal("standalone properties accepted for landmark identity")
	}
}

func TestBoundedInputsAndRequiredFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.html")
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(path, 2); err == nil {
		t.Fatal("oversized file accepted")
	}
	if _, err := readBounded(t.TempDir(), 10); err == nil {
		t.Fatal("directory accepted as an input file")
	}
	if err := checkPrivateKeyPEM([]byte("not PEM")); err == nil {
		t.Fatal("invalid private key accepted")
	}
	if err := run(context.Background(), nil); err == nil {
		t.Fatal("missing configuration accepted")
	}
}
