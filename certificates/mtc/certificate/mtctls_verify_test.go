// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"
	"errors"
	"testing"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func TestMTCTLSPeerBinding(t *testing.T) {
	id := []byte{0x81, 0xfd, 0x59, 1}
	valid := mtctls.ConnectionState{
		Version:                 mtctls.VersionTLS13,
		PeerTrustAnchorMatched:  true,
		RequestedTrustAnchorIDs: [][]byte{{0x2a}, id},
		PeerCertificates:        []*x509.Certificate{{Raw: []byte{1}}},
	}
	acceptGroup := func(uint64, uint64) bool { return true }
	if err := checkTLSTrustAnchorPeer(valid, id, id, acceptGroup); err != nil {
		t.Fatalf("locally requested MTC anchor was rejected: %v", err)
	}
	checks := map[string]func(*mtctls.ConnectionState){
		"TLS 1.2": func(state *mtctls.ConnectionState) {
			state.Version = mtctls.VersionTLS12
		},
		"resumed session": func(state *mtctls.ConnectionState) {
			state.DidResume = true
		},
		"missing marker": func(state *mtctls.ConnectionState) {
			state.PeerTrustAnchorMatched = false
		},
		"missing leaf": func(state *mtctls.ConnectionState) {
			state.PeerCertificates = nil
		},
		"missing request": func(state *mtctls.ConnectionState) {
			state.RequestedTrustAnchorIDs = nil
		},
		"different request": func(state *mtctls.ConnectionState) {
			state.RequestedTrustAnchorIDs = [][]byte{{0x2a}}
		},
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			state := valid
			change(&state)
			if err := checkTLSTrustAnchorPeer(state, id, id,
				acceptGroup); !errors.Is(err, ErrCertificate) {
				t.Fatalf("invalid TLS selection accepted: %v", err)
			}
		})
	}
}

func TestLandmarkGroupIDParsingAndBounds(t *testing.T) {
	caID := []byte{0x81, 0xfd, 0x59, 100}
	groupID, err := LandmarkGroupID(caID, 8, 42)
	if err != nil {
		t.Fatal(err)
	}
	if log, landmark, ok := ParseLandmarkGroupID(caID, groupID); !ok ||
		log != 8 || landmark != 42 {
		t.Fatalf("valid group parsed as %d.%d, %v", log, landmark, ok)
	}
	for _, invalid := range [][]byte{
		{0x81, 0xfd, 0x59, 101, 2, 8, 42},
		{0x81, 0xfd, 0x59, 100, 1, 8, 42},
		{0x81, 0xfd, 0x59, 100, 2, 8, 42, 1},
		{0x81, 0xfd, 0x59, 100, 2, 0, 42},
	} {
		if _, _, ok := ParseLandmarkGroupID(caID, invalid); ok {
			t.Fatalf("invalid group %x was accepted", invalid)
		}
	}
}
