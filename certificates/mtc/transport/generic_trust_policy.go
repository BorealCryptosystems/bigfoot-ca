// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// GenericTrustPolicyV1 is an out-of-band, per-authority MTC policy. Its
// revocation choice and trusted landmark subtrees are authenticated together.
// Distribution "policy" means the policy publisher has authenticated the
// landmark subtrees against the configured cosigner requirements before update.
// Distribution "c2sp-private" instead permits live landmark retrieval from the
// separately pinned private C2SP client under the same cosigner policy.
type GenericTrustPolicyV1 struct {
	FormatVersion        uint8
	PolicyVersion        uint64
	AuthorityID          string
	ExpiresAt            int64
	Distribution         string
	CAID                 []byte
	LogNumber            uint16
	Mode                 certificate.TrustMode
	CAPublic             []byte
	Cosigners            []GenericPolicyCosigner
	MinimumValid         int
	Landmarks            []certificate.GenericLandmark `json:",omitempty"`
	LDP                  *ldp.RetrievalPolicy          `json:",omitempty"`
	Revocation           string
	CRLDER               []byte
	MaxCRLBytes          int
	MaxCRLEntries        int
	CACertificateDER     []byte
	IntermediateDER      [][]byte
	RootsDER             [][]byte
	Purpose              x509.ExtKeyUsage
	DNSName              string
	MaxChainCertificates int
	MaxChainBytes        int
	MaxNameWork          int
	MaxPolicyWork        int
	Limits               certificate.Limits
}

type GenericPolicyCosigner struct {
	ID        []byte
	Role      string
	Algorithm string
	Public    []byte
	Required  bool
}

func trustPolicyActiveAt(expiresAt int64, now time.Time) bool {
	return now.Before(time.Unix(expiresAt, 0))
}

// EncodeGenericTrustPolicyV1 returns the exact canonical bytes to pin during
// out-of-band bootstrap. It validates the full policy before returning them.
func EncodeGenericTrustPolicyV1(policy GenericTrustPolicyV1, now time.Time,
	maxBytes int,
) ([]byte, string, error) {
	data, err := json.Marshal(policy)
	if err != nil {
		return nil, "", errInput
	}
	_, trust, err := DecodeGenericTrustPolicyV1(data, now, maxBytes)
	if err != nil {
		return nil, "", err
	}
	identity, err := certificate.GenericTrustStateIdentity(trust)
	if err != nil {
		return nil, "", errInput
	}
	return data, identity, nil
}

// DecodeGenericTrustPolicyV1 rejects unknown, duplicate and noncanonical JSON
// before constructing verification keys. The caller supplies current time,
// expected CA/log identity and version through its truststate binding.
func DecodeGenericTrustPolicyV1(data []byte, now time.Time,
	maxBytes int,
) (GenericTrustPolicyV1, certificate.GenericTrust, error) {
	var document GenericTrustPolicyV1
	if maxBytes <= 0 || len(data) == 0 || len(data) > maxBytes ||
		!boundedJSONDepth(data, 8) || now.IsZero() {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil ||
		decoder.Decode(new(any)) != io.EOF {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(data, canonical) ||
		document.FormatVersion != 1 || document.PolicyVersion == 0 ||
		!trustPolicyActiveAt(document.ExpiresAt, now) ||
		(document.Distribution != "none" && document.Distribution != "policy" &&
			document.Distribution != "c2sp-private" &&
			document.Distribution != "ldp-amendment-v1") ||
		(document.Distribution == "none" && len(document.Landmarks) != 0) ||
		(document.Distribution == "c2sp-private" && len(document.Landmarks) != 0) ||
		(document.Distribution == "policy" && len(document.Landmarks) == 0) ||
		(document.Distribution == "ldp-amendment-v1" &&
			len(document.Landmarks) != 0) ||
		(document.Distribution == "ldp-amendment-v1" &&
			(document.LDP == nil || document.LDP.Validate() != nil)) ||
		(document.Distribution != "ldp-amendment-v1" &&
			document.LDP != nil) ||
		(document.Revocation != "crl" &&
			document.Revocation != "not-required") ||
		len(document.Cosigners) == 0 ||
		len(document.Cosigners) > document.Limits.MaxCosignatures {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(),
		document.CAPublic)
	if err != nil {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	revocation := certificate.RevocationCRLRequired
	if document.Revocation == "not-required" {
		if len(document.CRLDER) != 0 || document.MaxCRLBytes != 0 ||
			document.MaxCRLEntries != 0 {
			return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
		}
		revocation = certificate.RevocationByPolicyNotRequired
	}
	var roots *x509.CertPool
	if document.Mode == certificate.TrustPKIX {
		if len(document.RootsDER) == 0 {
			return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
		}
		roots, err = rootPool(document.RootsDER)
		if err != nil {
			return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
		}
	} else if len(document.RootsDER) != 0 {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	cosigners := make([]certificate.PolicyCosigner, 0, len(document.Cosigners))
	for _, signer := range document.Cosigners {
		if signer.Algorithm != "ML-DSA-44" {
			return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
		}
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), signer.Public)
		if err != nil {
			return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
		}
		cosigners = append(cosigners, certificate.PolicyCosigner{
			ID: signer.ID, Role: signer.Role,
			Algorithm: signer.Algorithm, Public: public,
			Required: signer.Required,
		})
	}
	trust := certificate.GenericTrust{
		AuthorityID:   document.AuthorityID,
		PolicyVersion: document.PolicyVersion,
		ExpiresAt:     time.Unix(document.ExpiresAt, 0).UTC(),
		Certificate: certificate.Trust{
			Mode: document.Mode, CAID: document.CAID,
			LogNumber: document.LogNumber, CAPublic: caPublic,
			Now: now.UTC(), Purpose: document.Purpose,
			DNSName:          document.DNSName,
			Revocation:       revocation,
			CRLDER:           document.CRLDER,
			MaxCRLBytes:      document.MaxCRLBytes,
			MaxCRLEntries:    document.MaxCRLEntries,
			CACertificateDER: document.CACertificateDER,
			IntermediateDER:  document.IntermediateDER, Roots: roots,
			MaxChainCertificates: document.MaxChainCertificates,
			MaxChainBytes:        document.MaxChainBytes,
			MaxNameWork:          document.MaxNameWork,
			MaxPolicyWork:        document.MaxPolicyWork,
			Limits:               document.Limits,
		},
		Cosigners: cosigners, MinimumValid: document.MinimumValid,
		Landmarks: document.Landmarks,
	}
	if trust.Validate() != nil {
		return GenericTrustPolicyV1{}, certificate.GenericTrust{}, errInput
	}
	return document, trust, nil
}

// ValidateGenericTrustPolicyForIdentity is passed to truststate.Bootstrap or
// ApplyAuthenticated with an independently pinned store identity and version.
func ValidateGenericTrustPolicyForIdentity(identity string,
	version uint64, maxBytes int,
) truststate.Validator {
	return func(data []byte) error {
		policy, trust, err := DecodeGenericTrustPolicyV1(data,
			time.Now().UTC(), maxBytes)
		if err != nil || policy.PolicyVersion != version {
			return errInput
		}
		actual, err := certificate.GenericTrustStateIdentity(trust)
		if err != nil || actual != identity {
			return errInput
		}
		return nil
	}
}

// VerifiedGenericTrust binds standalone and relative verification to one
// durable policy snapshot. Updates during verification cause refusal.
type VerifiedGenericTrust struct {
	state        *truststate.Store
	snapshot     truststate.Snapshot
	trust        certificate.GenericTrust
	distribution string
}

func (verified VerifiedGenericTrust) current() bool {
	if verified.state == nil {
		return false
	}
	current, err := verified.state.Snapshot()
	return err == nil && current.Version == verified.snapshot.Version &&
		current.Digest == verified.snapshot.Digest
}

// OpenGenericTrust checks the policy version and CA/log identity against the
// separate high-water store before exposing a standalone verifier.
func OpenGenericTrust(state *truststate.Store,
	maxBytes int,
) (VerifiedGenericTrust, error) {
	if state == nil || maxBytes <= 0 {
		return VerifiedGenericTrust{}, errInput
	}
	snapshot, err := state.Snapshot()
	if err != nil {
		return VerifiedGenericTrust{}, ErrRemote
	}
	policy, trust, err := DecodeGenericTrustPolicyV1(snapshot.Payload,
		time.Now().UTC(), maxBytes)
	if err != nil || policy.PolicyVersion != snapshot.Version {
		return VerifiedGenericTrust{}, ErrRemote
	}
	identity, err := certificate.GenericTrustStateIdentity(trust)
	if err != nil || identity != state.Identity() {
		return VerifiedGenericTrust{}, ErrRemote
	}
	return VerifiedGenericTrust{
		state: state, snapshot: snapshot, trust: trust,
		distribution: policy.Distribution,
	}, nil
}

func (verified VerifiedGenericTrust) VerifyStandalone(der []byte) (
	*x509.Certificate, error,
) {
	if !verified.current() {
		return nil, ErrRemote
	}
	trust := verified.trust
	trust.Certificate.Now = time.Now().UTC()
	cert, err := certificate.VerifyStandaloneWithPolicy(der, trust)
	if err != nil {
		return nil, err
	}
	if !verified.current() {
		return nil, ErrRemote
	}
	return cert, nil
}

// Landmark returns the earliest trusted landmark for an issuance index.
func (verified VerifiedGenericTrust) Landmark(index uint64) (
	certificate.GenericLandmarkSelection, error,
) {
	if !verified.current() {
		return certificate.GenericLandmarkSelection{}, ErrRemote
	}
	trust := verified.trust
	trust.Certificate.Now = time.Now().UTC()
	selected, err := trust.SelectLandmark(index)
	if err != nil || !verified.current() {
		return certificate.GenericLandmarkSelection{}, ErrRemote
	}
	return selected, nil
}

// VerifyRelative checks the proof and CA path under the same policy snapshot
// used to approve the landmark subtree, including its revocation choice.
func (verified VerifiedGenericTrust) VerifyRelative(der []byte) (
	*x509.Certificate, certificate.GenericLandmarkSelection, error,
) {
	if !verified.current() {
		return nil, certificate.GenericLandmarkSelection{}, ErrRemote
	}
	trust := verified.trust
	trust.Certificate.Now = time.Now().UTC()
	cert, selected, err := certificate.VerifyLandmarkRelativeWithPolicy(der, trust)
	if err != nil || !verified.current() {
		return nil, certificate.GenericLandmarkSelection{}, ErrRemote
	}
	return cert, selected, nil
}
