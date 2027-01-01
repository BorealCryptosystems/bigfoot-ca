// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// PolicyCosigner is independently approved trust input for one MTC proof
// signer. Required signers must all verify in addition to the minimum quorum.
// The only implemented algorithm is ML-DSA-44; other values fail closed.
type PolicyCosigner struct {
	ID        []byte
	Role      string
	Algorithm string
	Public    *mldsa.PublicKey
	Required  bool
}

// GenericTrust is a per-authority, per-log verification policy.
// The caller must obtain it from an authenticated out-of-band policy bound to
// AuthorityID and PolicyVersion. It is not constructed from a certificate or
// ACME response. Landmark subtrees are approved in that same policy.
type GenericTrust struct {
	AuthorityID   string
	PolicyVersion uint64
	ExpiresAt     time.Time
	Certificate   Trust
	Cosigners     []PolicyCosigner
	MinimumValid  int
	Landmarks     []GenericLandmark
	// RequireTrustedSubtree disallows standalone quorum fallback. A
	// continuity verifier sets it from the installed policy. The caller
	// must still check live generation, conflict and revocation state.
	RequireTrustedSubtree bool `json:"-"`
}

// Validate rejects incomplete or ambiguous policies before proof parsing.
func (policy GenericTrust) Validate() error {
	return policy.validate(true)
}

// ValidateStructure checks policy parameters without requiring a current CRL
// or an unexpired policy. It supports configuration preparation and inspection
// of durable security floors, including urgent removal of trusted subtrees.
// It does not validate a certificate, authenticate subtree roots, or approve a
// policy transition. Verification methods still require Validate to succeed.
func (policy GenericTrust) ValidateStructure() error {
	return policy.validate(false)
}

func (policy GenericTrust) validate(requireCurrentStatus bool) error {
	base := policy.Certificate
	if !validGenericAuthorityID(policy.AuthorityID) ||
		policy.PolicyVersion == 0 || policy.ExpiresAt.IsZero() ||
		requireCurrentStatus && !base.Now.Before(policy.ExpiresAt) ||
		base.MirrorPublic != nil || len(base.MirrorID) != 0 ||
		(base.Revocation != RevocationCRLRequired &&
			base.Revocation != RevocationByPolicyNotRequired) ||
		len(policy.Cosigners) == 0 ||
		len(policy.Cosigners) > base.Limits.MaxCosignatures ||
		policy.MinimumValid < 1 ||
		policy.MinimumValid > len(policy.Cosigners) {
		return ErrCertificate
	}
	if err := base.validateInputs(requireCurrentStatus); err != nil {
		return err
	}
	if base.Revocation == RevocationCRLRequired {
		if requireCurrentStatus {
			issuer, err := IssuerName(base.CAID)
			if err != nil || validDirectCRLPolicy(issuer, base) == nil {
				return ErrCertificate
			}
		}
	} else if len(base.CRLDER) != 0 || base.MaxCRLBytes != 0 ||
		base.MaxCRLEntries != 0 {
		return ErrCertificate
	}
	required := 0
	caRequired := false
	for i, signer := range policy.Cosigners {
		if _, err := Name(signer.ID); err != nil ||
			!validGenericRole(signer.Role) ||
			signer.Algorithm != "ML-DSA-44" || signer.Public == nil ||
			signer.Public.Parameters().String() != "ML-DSA-44" {
			return ErrCertificate
		}
		if signer.Required {
			required++
		}
		if bytes.Equal(signer.ID, base.CAID) {
			if !signer.Required ||
				!bytes.Equal(signer.Public.Bytes(), base.CAPublic.Bytes()) {
				return ErrCertificate
			}
			caRequired = true
		}
		for _, earlier := range policy.Cosigners[:i] {
			if bytes.Equal(signer.ID, earlier.ID) ||
				bytes.Equal(signer.Public.Bytes(), earlier.Public.Bytes()) {
				return ErrCertificate
			}
		}
	}
	if !caRequired || required > policy.MinimumValid {
		return ErrCertificate
	}
	return policy.validateLandmarks()
}

// GenericTrustStateIdentity binds the durable policy store to one CA and log.
// A change of CA key requires a new trust state; cosigner policy changes are
// versioned by the independent high-water store.
func GenericTrustStateIdentity(policy GenericTrust) (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	origin, err := LogOrigin(policy.Certificate.CAID,
		policy.Certificate.LogNumber)
	if err != nil {
		return "", err
	}
	material := appendLengthAndBytes(nil, []byte("MTC generic trust state v1"))
	material = appendLengthAndBytes(material, []byte(policy.AuthorityID))
	material = appendLengthAndBytes(material, policy.Certificate.CAID)
	var logNumber [2]byte
	binary.BigEndian.PutUint16(logNumber[:], policy.Certificate.LogNumber)
	material = appendLengthAndBytes(material, logNumber[:])
	material = appendLengthAndBytes(material,
		policy.Certificate.CAPublic.Bytes())
	digest := sha256.Sum256(material)
	return origin + "/" + hex.EncodeToString(digest[:]), nil
}

func validGenericAuthorityID(value string) bool {
	if len(value) == 0 || len(value) > 255 {
		return false
	}
	for _, b := range []byte(value) {
		if b < '!' || b > '~' {
			return false
		}
	}
	return true
}

func validGenericRole(value string) bool {
	if len(value) == 0 || len(value) > 32 {
		return false
	}
	for _, b := range []byte(value) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' || b == '-' || b == '_' {
			continue
		}
		return false
	}
	return true
}

// VerifyStandaloneWithPolicy validates a standalone MTC certificate under a
// separately authenticated authority policy. It performs no network access.
func VerifyStandaloneWithPolicy(der []byte, policy GenericTrust) (
	*x509.Certificate, error,
) {
	return verifyStandaloneWithPolicy(der, policy, false)
}

// VerifyStandaloneForLifecycleWithPolicy defers only the leaf-expiry check.
func VerifyStandaloneForLifecycleWithPolicy(der []byte, policy GenericTrust) (
	*x509.Certificate, error,
) {
	return verifyStandaloneWithPolicy(der, policy, true)
}

func verifyStandaloneWithPolicy(der []byte, policy GenericTrust,
	allowExpiredLeaf bool,
) (*x509.Certificate, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	trust := policy.Certificate
	parsed, err := parse(der, trust.Limits)
	if err != nil || parsed.LogNumber != trust.LogNumber {
		return nil, ErrCertificate
	}
	if err := verifyCertificateBasics(parsed, trust, allowExpiredLeaf); err != nil {
		return nil, err
	}
	origin, err := LogOrigin(trust.CAID, parsed.LogNumber)
	if err != nil {
		return nil, ErrCertificate
	}
	subtree, err := merkle.EvaluateInclusion(parsed.Proof.Subtree.Start,
		parsed.Proof.Subtree.End, parsed.Index,
		merkle.LeafHash(parsed.Entry), parsed.Proof.Inclusion)
	if err != nil {
		return nil, ErrCertificate
	}
	// MTC-09 section 7.2 checks a matching trusted interval before the
	// certificate's cosignatures. A conflicting hash is terminal, even when
	// those cosignatures would otherwise satisfy the policy. Expired landmark
	// roots no longer supply trust; ordinary signature verification remains.
	for _, landmark := range policy.Landmarks {
		if !trust.Now.Before(time.Unix(landmark.ExpiresAt, 0)) {
			continue
		}
		for _, trusted := range landmark.Subtrees {
			if trusted.Start == parsed.Proof.Subtree.Start && trusted.End == parsed.Proof.Subtree.End {
				if !bytes.Equal(trusted.Hash, subtree[:]) {
					return nil, ErrCertificate
				}
				return parsed.Certificate, nil
			}
		}
	}
	if policy.RequireTrustedSubtree {
		return nil, ErrCertificate
	}
	verified := make(map[string]bool, len(policy.Cosigners))
	for _, signature := range parsed.Proof.Signatures {
		var approved *PolicyCosigner
		for i := range policy.Cosigners {
			if bytes.Equal(signature.ID, policy.Cosigners[i].ID) {
				approved = &policy.Cosigners[i]
				break
			}
		}
		// The proof may contain GREASE or other cosigners outside this
		// authenticated policy. They neither satisfy nor defeat its quorum.
		if approved == nil {
			continue
		}
		if verified[string(signature.ID)] {
			return nil, ErrCertificate
		}
		name, err := Name(approved.ID)
		if err != nil || cosign.Verify(approved.Public, cosign.Signature{
			Name: name, Timestamp: 0, Bytes: signature.Signature,
		}, origin, parsed.Proof.Subtree.Start,
			parsed.Proof.Subtree.End, subtree) != nil {
			return nil, ErrCertificate
		}
		verified[string(signature.ID)] = true
	}
	if len(verified) < policy.MinimumValid {
		return nil, ErrCertificate
	}
	for _, signer := range policy.Cosigners {
		if signer.Required && !verified[string(signer.ID)] {
			return nil, ErrCertificate
		}
	}
	return parsed.Certificate, nil
}
