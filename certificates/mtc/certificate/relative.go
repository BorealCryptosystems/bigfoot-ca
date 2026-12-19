// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// LandmarkWindow is an externally obtained landmark and its predecessor.
// Number is its sequence number; zero means no exact TLS trust-anchor ID.
// The checkpoint and consistency proof, rather than this metadata alone,
// authenticate the selected subtree.
type LandmarkWindow struct {
	Number       uint64
	PreviousSize uint64
	Size         uint64
	Expires      int64
}

// TrustedSubtree can only be produced after checking both checkpoint
// signatures and the consistency proof under the supplied trust policy.
type TrustedSubtree struct {
	interval       merkle.Interval
	hash           merkle.Hash
	caID           []byte
	mirrorID       []byte
	logNumber      uint16
	landmarkNumber uint64
	caKeyHash      [32]byte
	mirrorKeyHash  [32]byte
	expires        int64
}

// LandmarkNumber is the authenticated landmark sequence number associated
// with this subtree. Zero denotes a subtree without a TLS trust-anchor ID.
func (subtree TrustedSubtree) LandmarkNumber() uint64 {
	return subtree.landmarkNumber
}

// ExpiresAt is the expiry supplied with the landmark window. The subtree
// hash is checked against a cosigned checkpoint; the caller's distribution
// channel must authenticate the landmark listing itself.
func (subtree TrustedSubtree) ExpiresAt() time.Time {
	if subtree.expires <= 0 {
		return time.Time{}
	}
	return time.Unix(subtree.expires, 0).UTC()
}

// AuthenticateLandmarkSubtree verifies one landmark subtree against a
// checkpoint signed by both the configured CA and the independent mirror.
// The caller obtains the landmark sequence and checkpoint through its chosen
// authenticated distribution channel; no network fetch occurs here.
func AuthenticateLandmarkSubtree(note []byte, trust Trust,
	window LandmarkWindow, interval merkle.Interval, hash merkle.Hash,
	consistency []merkle.Hash, maxNoteBytes int,
) (TrustedSubtree, error) {
	if err := trust.validate(); err != nil {
		return TrustedSubtree{}, err
	}
	if maxNoteBytes <= 0 || len(note) == 0 || len(note) > maxNoteBytes ||
		window.PreviousSize >= window.Size || window.Expires <= trust.Now.Unix() ||
		window.Size > merkle.MaxTreeSize ||
		!merkle.ValidSubtree(interval.Start, interval.End) ||
		interval.Start == interval.End || len(consistency) > 96 {
		return TrustedSubtree{}, ErrCertificate
	}
	left, right, err := merkle.Cover(window.PreviousSize, window.Size)
	if err != nil || interval != left && interval != right {
		return TrustedSubtree{}, ErrCertificate
	}
	origin, err := LogOrigin(trust.CAID, trust.LogNumber)
	if err != nil {
		return TrustedSubtree{}, ErrCertificate
	}
	caName, _ := Name(trust.CAID)
	mirrorName, _ := Name(trust.MirrorID)
	caState, _, err := cosign.ParseCheckpointNote(note, origin, caName,
		trust.CAPublic)
	if err != nil {
		return TrustedSubtree{}, ErrCertificate
	}
	mirrorState, _, err := cosign.ParseCheckpointNote(note, origin, mirrorName,
		trust.MirrorPublic)
	if err != nil || mirrorState != caState || caState.Size < window.Size ||
		!merkle.VerifyConsistency(caState.Size, interval.Start, interval.End,
			consistency, hash, caState.Root) {
		return TrustedSubtree{}, ErrCertificate
	}
	return TrustedSubtree{
		interval: interval, hash: hash,
		caID: bytes.Clone(trust.CAID), mirrorID: bytes.Clone(trust.MirrorID),
		logNumber:      trust.LogNumber,
		landmarkNumber: window.Number,
		caKeyHash:      sha256.Sum256(trust.CAPublic.Bytes()),
		mirrorKeyHash:  sha256.Sum256(trust.MirrorPublic.Bytes()),
		expires:        window.Expires,
	}, nil
}

// VerifyLandmarkRelative validates a proof using only an independently
// authenticated trusted subtree. It applies the same certificate, name,
// purpose, revocation and CA-chain checks as VerifyStandalone and never
// falls back to accepting untrusted inclusion hashes or missing signatures.
func VerifyLandmarkRelative(der []byte, trust Trust,
	subtree TrustedSubtree,
) (*x509.Certificate, error) {
	return verifyLandmarkRelative(der, trust, subtree, false)
}

// VerifyLandmarkRelativeForLifecycle defers only the old leaf's expiry
// decision to the provisioner. The landmark, checkpoint, chain, revocation
// and all other trust checks remain mandatory.
func VerifyLandmarkRelativeForLifecycle(der []byte, trust Trust,
	subtree TrustedSubtree,
) (*x509.Certificate, error) {
	return verifyLandmarkRelative(der, trust, subtree, true)
}

func verifyLandmarkRelative(der []byte, trust Trust,
	subtree TrustedSubtree, allowExpiredLeaf bool,
) (*x509.Certificate, error) {
	if err := trust.validate(); err != nil {
		return nil, err
	}
	if subtree.logNumber != trust.LogNumber ||
		!bytes.Equal(subtree.caID, trust.CAID) ||
		!bytes.Equal(subtree.mirrorID, trust.MirrorID) ||
		subtree.caKeyHash != sha256.Sum256(trust.CAPublic.Bytes()) ||
		subtree.mirrorKeyHash != sha256.Sum256(trust.MirrorPublic.Bytes()) ||
		trust.Now.Unix() >= subtree.expires {
		return nil, ErrCertificate
	}
	parsed, err := parse(der, trust.Limits)
	if err != nil || parsed.LogNumber != trust.LogNumber ||
		parsed.Proof.Subtree != subtree.interval ||
		len(parsed.Proof.Signatures) != 0 ||
		parsed.Certificate.NotAfter.After(time.Unix(subtree.expires, 0)) {
		return nil, ErrCertificate
	}
	if err := verifyCertificateBasics(parsed, trust, allowExpiredLeaf); err != nil {
		return nil, err
	}
	hash, err := merkle.EvaluateInclusion(parsed.Proof.Subtree.Start,
		parsed.Proof.Subtree.End, parsed.Index,
		merkle.LeafHash(parsed.Entry), parsed.Proof.Inclusion)
	if err != nil || hash != subtree.hash {
		return nil, ErrCertificate
	}
	return parsed.Certificate, nil
}
