// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTrustAnchorListRoundTrip(t *testing.T) {
	ids := [][]byte{{0x81, 0xfd, 0x59, 0x01}, {0x2a}}
	encoded, err := trustAnchorList(ids, true)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTrustAnchorList(encoded, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ids {
		if !bytes.Equal(ids[i], parsed[i]) {
			t.Fatalf("ID %d changed", i)
		}
	}
	parsed[0][0] = 0
	if ids[0][0] == 0 {
		t.Fatal("parser returned caller-owned input")
	}
}

func TestTrustAnchorListRejectsMalformed(t *testing.T) {
	cases := [][]byte{
		{}, {0}, {0, 0}, {0, 1, 0}, {0, 2, 2, 1},
		{0, 2, 1, 0x80}, {0, 3, 2, 0x80, 0}, {0, 1, 1},
	}
	for _, input := range cases {
		if _, err := parseTrustAnchorList(input, false); err == nil {
			t.Fatalf("accepted malformed list %x", input)
		}
	}
	if _, err := trustAnchorList([][]byte{bytes.Repeat([]byte{1}, 33)}, true); err == nil {
		t.Fatal("accepted oversized ID")
	}
}

func TestClientHelloTrustAnchorExtension(t *testing.T) {
	hello := &clientHelloMsg{
		vers:                VersionTLS12,
		random:              make([]byte, 32),
		cipherSuites:        []uint16{TLS_AES_128_GCM_SHA256},
		compressionMethods:  []uint8{0},
		trustAnchorsPresent: true,
		trustAnchorIDs:      [][]byte{{0x2a}},
	}
	wire, err := hello.marshal()
	if err != nil {
		t.Fatal(err)
	}
	var parsed clientHelloMsg
	if !parsed.unmarshal(wire) || !parsed.trustAnchorsPresent ||
		len(parsed.trustAnchorIDs) != 1 || !bytes.Equal(parsed.trustAnchorIDs[0], []byte{0x2a}) {
		t.Fatal("trust anchor extension changed during ClientHello round trip")
	}
	clone := parsed.clone()
	clone.trustAnchorIDs[0][0] = 0
	if parsed.trustAnchorIDs[0][0] == 0 {
		t.Fatal("ClientHello clone shares trust anchor IDs")
	}
}

func TestEncryptedExtensionsTrustAnchors(t *testing.T) {
	m := &encryptedExtensionsMsg{
		trustAnchorsPresent:     true,
		availableTrustAnchorIDs: [][]byte{{0x2a}},
	}
	wire, err := m.marshal()
	if err != nil {
		t.Fatal(err)
	}
	var parsed encryptedExtensionsMsg
	if !parsed.unmarshal(wire) || !parsed.trustAnchorsPresent ||
		len(parsed.availableTrustAnchorIDs) != 1 ||
		!bytes.Equal(parsed.availableTrustAnchorIDs[0], []byte{0x2a}) {
		t.Fatal("available trust anchors changed during round trip")
	}
	if _, err := (&encryptedExtensionsMsg{trustAnchorsPresent: true}).marshal(); err == nil {
		t.Fatal("accepted empty available list")
	}
}

func TestCertificateRequestTrustAnchors(t *testing.T) {
	request := &certificateRequestMsgTLS13{
		trustAnchorsPresent: true,
		trustAnchorIDs:      [][]byte{{0x2a}},
	}
	wire, err := request.marshal()
	if err != nil {
		t.Fatal(err)
	}
	var parsed certificateRequestMsgTLS13
	if !parsed.unmarshal(wire) || !parsed.trustAnchorsPresent ||
		len(parsed.trustAnchorIDs) != 1 ||
		!bytes.Equal(parsed.trustAnchorIDs[0], []byte{0x2a}) {
		t.Fatal("requested trust anchors changed during round trip")
	}
	// The CertificateRequest contains one extension, beginning at byte 7.
	duplicate := append(append([]byte(nil), wire...), wire[7:]...)
	binary.BigEndian.PutUint16(duplicate[5:7], uint16(len(duplicate)-7))
	length := len(duplicate) - 4
	duplicate[1], duplicate[2], duplicate[3] =
		byte(length>>16), byte(length>>8), byte(length)
	if parsed.unmarshal(duplicate) {
		t.Fatal("accepted duplicate trust_anchors in CertificateRequest")
	}
	malformed := append([]byte(nil), wire...)
	malformed[13] = 33
	if parsed.unmarshal(malformed) {
		t.Fatal("accepted malformed trust anchor ID in CertificateRequest")
	}
}

func TestClientTrustAnchorsDisableSessionTickets(t *testing.T) {
	handshake := &serverHandshakeStateTLS13{
		c: &Conn{config: &Config{
			RequestedClientTrustAnchorIDs: [][]byte{{0x2a}},
		}},
		clientHello: &clientHelloMsg{
			pskModes: []uint8{pskModeDHE},
		},
	}
	if handshake.shouldSendSessionTickets() {
		t.Fatal("issued a resumable session for trust-anchor client authentication")
	}
	if err := handshake.checkForResumption(); err != nil || handshake.usingPSK {
		t.Fatalf("resumed a trust-anchor client authentication session: %v", err)
	}
}

func TestCertificateTrustAnchorMarker(t *testing.T) {
	m := &certificateMsgTLS13{
		certificate:        Certificate{Certificate: [][]byte{{1}, {2}}},
		trustAnchorMatched: true,
	}
	wire, err := m.marshal()
	if err != nil {
		t.Fatal(err)
	}
	var parsed certificateMsgTLS13
	if !parsed.unmarshal(wire) || !parsed.trustAnchorMatched {
		t.Fatal("first CertificateEntry marker was lost")
	}
	markerOnSecond := []byte{
		typeCertificate, 0, 0, 20, 0, 0, 0, 16,
		0, 0, 1, 1, 0, 0,
		0, 0, 1, 2, 0, 4, 0xca, 0x34, 0, 0,
	}
	if parsed.unmarshal(markerOnSecond) {
		t.Fatal("accepted marker on second CertificateEntry")
	}
}
