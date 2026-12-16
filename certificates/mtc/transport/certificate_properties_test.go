// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"testing"
)

func TestEncodeCertificateProperties(t *testing.T) {
	// The example ID 32473.1 in draft-ietf-tls-trust-anchor-ids-08 section 4.
	id := []byte{0x81, 0xfd, 0x59, 0x01}
	want := []byte{0, 8, 0, 0, 0, 4, 0x81, 0xfd, 0x59, 0x01}
	got, err := EncodeCertificateProperties(id, nil)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ID-only properties: %x, %v", got, err)
	}
	encoded, err := CertificatePropertiesPEM(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE PROPERTIES" ||
		len(rest) != 0 || !bytes.Equal(block.Bytes, want) {
		t.Fatalf("PEM properties: %v, %x", block, rest)
	}
	withGroup, err := EncodeCertificateProperties(id,
		[][]byte{{0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 1, 2}})
	if err != nil || len(withGroup) != 25 || withGroup[10] != 0 ||
		withGroup[11] != 1 || withGroup[16] != 8 {
		t.Fatalf("ordered properties with group: %x, %v", withGroup, err)
	}
	decodedID, decodedGroups, err := DecodeCertificateProperties(withGroup)
	if err != nil || !bytes.Equal(decodedID, id) || len(decodedGroups) != 1 ||
		!bytes.Equal(decodedGroups[0], []byte{0x81, 0xfd, 0x59,
			0x81, 0xfd, 0x59, 1, 2}) {
		t.Fatalf("decoded properties: %x, %x, %v", decodedID, decodedGroups, err)
	}
}

func TestDecodeCertificatePropertiesDraftExample(t *testing.T) {
	// draft-ietf-tls-trust-anchor-ids-08, section 7.3.
	data, err := base64.StdEncoding.DecodeString(
		"ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==")
	if err != nil {
		t.Fatal(err)
	}
	id, groups, err := DecodeCertificateProperties(data)
	if err != nil || !bytes.Equal(id, []byte{0x81, 0xfd, 0x59, 1}) ||
		len(groups) != 2 {
		t.Fatalf("draft example: %x, %x, %v", id, groups, err)
	}
	reencoded, err := EncodeCertificateProperties(id, groups)
	if err != nil || !bytes.Equal(reencoded, data) {
		t.Fatalf("draft example encoding: %x, %v", reencoded, err)
	}
}

func TestEncodeCertificatePropertiesRefusesInvalidInput(t *testing.T) {
	id := []byte{0x81, 0xfd, 0x59, 0x01}
	for _, tc := range []struct {
		name   string
		id     []byte
		groups [][]byte
	}{
		{name: "empty ID"},
		{name: "noncanonical ID", id: []byte{0x80, 1}},
		{name: "empty pattern", id: id, groups: [][]byte{{}}},
		{name: "truncated pair", id: id, groups: [][]byte{{1}}},
		{name: "infinite minimum", id: id, groups: [][]byte{{0x80, 1}}},
		{name: "descending range", id: id, groups: [][]byte{{2, 1}}},
		{name: "noncanonical range", id: id, groups: [][]byte{{0x80, 0, 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeCertificateProperties(tc.id, tc.groups); err == nil {
				t.Fatal("invalid property set accepted")
			}
		})
	}
}

func TestDecodeCertificatePropertiesRefusesMalformed(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		{0, 1},
		{0, 4, 0, 0, 0, 4},
		{0, 12, 0, 0, 0, 4, 0x81, 0xfd, 0x59, 1, 0, 0, 0, 0},
		{0, 8, 0, 0, 0, 4, 0x80, 0xfd, 0x59, 1},
	} {
		if _, _, err := DecodeCertificateProperties(data); err == nil {
			t.Fatalf("malformed property list accepted: %x", data)
		}
	}
}
