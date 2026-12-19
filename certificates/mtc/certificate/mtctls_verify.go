// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"strconv"
	"strings"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

// VerifyTLSStandalonePeer validates a peer selected by TLS trust_anchors
// against an independently configured MTC policy. The TLS extension only
// selects a path: the certificate proof and issuer remain independently
// verified here. Use this as mtctls.Config.VerifyConnection when ordinary
// PKIX verification cannot validate the MTC leaf.
func VerifyTLSStandalonePeer(state mtctls.ConnectionState, trust Trust) error {
	if err := checkTLSTrustAnchorPeer(state, trust.CAID, trust.CAID,
		func(uint64, uint64) bool { return true }); err != nil {
		return err
	}
	_, err := VerifyStandalone(state.PeerCertificates[0].Raw, trust)
	return err
}

// VerifyTLSLandmarkRelativePeer applies the same TLS binding and validates
// the peer against an independently authenticated trusted subtree.
func VerifyTLSLandmarkRelativePeer(state mtctls.ConnectionState,
	trust Trust, subtree TrustedSubtree,
) error {
	landmarkID, err := LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, subtree.landmarkNumber)
	if err != nil {
		return ErrCertificate
	}
	if err := checkTLSTrustAnchorPeer(state, trust.CAID, landmarkID,
		func(logNumber, landmarkNumber uint64) bool {
			return logNumber == uint64(trust.LogNumber) &&
				landmarkNumber >= subtree.landmarkNumber
		}); err != nil {
		return err
	}
	_, err = VerifyLandmarkRelative(state.PeerCertificates[0].Raw, trust, subtree)
	return err
}

func checkTLSTrustAnchorPeer(state mtctls.ConnectionState, caID, individualID []byte,
	acceptGroup func(logNumber, landmarkNumber uint64) bool,
) error {
	if state.Version != mtctls.VersionTLS13 || state.DidResume ||
		!state.PeerTrustAnchorMatched || len(state.PeerCertificates) == 0 {
		return ErrCertificate
	}
	for _, requested := range state.RequestedTrustAnchorIDs {
		if bytes.Equal(requested, individualID) {
			return nil
		}
		logNumber, landmarkNumber, ok := ParseLandmarkGroupID(caID, requested)
		if ok && acceptGroup(logNumber, landmarkNumber) {
			return nil
		}
	}
	return ErrCertificate
}

// ParseLandmarkGroupID recognizes one canonical caID.2.log.landmark group
// identifier under the supplied CA ID. It does not authenticate group trust.
func ParseLandmarkGroupID(caID, requested []byte) (uint64, uint64, bool) {
	caName, err := Name(caID)
	if err != nil {
		return 0, 0, false
	}
	groupName, err := Name(requested)
	if err != nil || !strings.HasPrefix(groupName, caName+".2.") {
		return 0, 0, false
	}
	components := strings.Split(strings.TrimPrefix(groupName, caName+".2."), ".")
	if len(components) != 2 {
		return 0, 0, false
	}
	logNumber, err := strconv.ParseUint(components[0], 10, 16)
	if err != nil || logNumber == 0 {
		return 0, 0, false
	}
	landmarkNumber, err := strconv.ParseUint(components[1], 10, 64)
	return logNumber, landmarkNumber, err == nil && landmarkNumber != 0
}
