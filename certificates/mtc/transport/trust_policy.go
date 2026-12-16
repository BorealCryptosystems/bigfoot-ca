// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// TrustPolicy is the complete, versioned validation policy carried by the
// private trust-update channel. RootsDER, rather than CertPool subjects,
// identifies the exact configured trust anchors.
type TrustPolicy struct {
	FormatVersion        uint8
	Mode                 certificate.TrustMode
	CAID                 []byte
	MirrorID             []byte
	LogNumber            uint16
	CAPublic             []byte
	MirrorPublic         []byte
	Purpose              x509.ExtKeyUsage
	DNSName              string
	RevokedRanges        []PolicySerialRange
	MaxRevokedRanges     int
	Revocation           certificate.RevocationMode
	CRLDER               []byte
	MaxCRLBytes          int
	MaxCRLEntries        int
	CACertificateDER     []byte
	IntermediateDER      [][]byte
	RootsDER             [][]byte
	MaxChainCertificates int
	MaxChainBytes        int
	MaxNameWork          int
	MaxPolicyWork        int
	Limits               certificate.Limits
}

type PolicySerialRange struct {
	Start string
	End   string
}

// EncodeTrustPolicy serializes a complete policy. For PKIX, rootsDER must
// describe exactly the supplied root pool, including each public key.
func EncodeTrustPolicy(trust certificate.Trust, rootsDER [][]byte) ([]byte, error) {
	if trust.Validate() != nil {
		return nil, errInput
	}
	pool, err := rootPool(rootsDER)
	if err != nil || trust.Mode == certificate.TrustPKIX &&
		(trust.Roots == nil || !trust.Roots.Equal(pool)) ||
		trust.Mode == certificate.TrustDirectKey && len(rootsDER) != 0 {
		return nil, errInput
	}
	policy := TrustPolicy{
		FormatVersion: 1, Mode: trust.Mode,
		CAID: trust.CAID, MirrorID: trust.MirrorID,
		LogNumber:    trust.LogNumber,
		CAPublic:     trust.CAPublic.Bytes(),
		MirrorPublic: trust.MirrorPublic.Bytes(),
		Purpose:      trust.Purpose, DNSName: trust.DNSName,
		MaxRevokedRanges: trust.MaxRevokedRanges,
		Revocation:       trust.Revocation, CRLDER: trust.CRLDER,
		MaxCRLBytes:          trust.MaxCRLBytes,
		MaxCRLEntries:        trust.MaxCRLEntries,
		CACertificateDER:     trust.CACertificateDER,
		IntermediateDER:      trust.IntermediateDER,
		RootsDER:             rootsDER,
		MaxChainCertificates: trust.MaxChainCertificates,
		MaxChainBytes:        trust.MaxChainBytes,
		MaxNameWork:          trust.MaxNameWork,
		MaxPolicyWork:        trust.MaxPolicyWork,
		Limits:               trust.Limits,
	}
	for _, item := range trust.RevokedRanges {
		policy.RevokedRanges = append(policy.RevokedRanges,
			PolicySerialRange{Start: item.Start.String(), End: item.End.String()})
	}
	return json.Marshal(policy)
}

func rootPool(rootsDER [][]byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, der := range rootsDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA {
			return nil, errInput
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// DecodeTrustPolicy rejects noncanonical JSON, unknown fields and invalid
// cryptographic or PKIX material. The current time is supplied for each use.
func DecodeTrustPolicy(data []byte, now time.Time,
	maxBytes int,
) (certificate.Trust, error) {
	policy, err := parseTrustPolicy(data, maxBytes)
	if err != nil || policy.FormatVersion != 1 {
		return certificate.Trust{}, errInput
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), policy.CAPublic)
	if err != nil {
		return certificate.Trust{}, errInput
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), policy.MirrorPublic)
	if err != nil {
		return certificate.Trust{}, errInput
	}
	roots, err := rootPool(policy.RootsDER)
	if err != nil || policy.Mode == certificate.TrustPKIX && len(policy.RootsDER) == 0 ||
		policy.Mode == certificate.TrustDirectKey && len(policy.RootsDER) != 0 {
		return certificate.Trust{}, errInput
	}
	trust := certificate.Trust{
		Mode: policy.Mode, CAID: policy.CAID, MirrorID: policy.MirrorID,
		LogNumber: policy.LogNumber, CAPublic: caPublic,
		MirrorPublic: mirrorPublic, Now: now,
		Purpose: policy.Purpose, DNSName: policy.DNSName,
		MaxRevokedRanges: policy.MaxRevokedRanges,
		Revocation:       policy.Revocation, CRLDER: policy.CRLDER,
		MaxCRLBytes:          policy.MaxCRLBytes,
		MaxCRLEntries:        policy.MaxCRLEntries,
		CACertificateDER:     policy.CACertificateDER,
		IntermediateDER:      policy.IntermediateDER,
		MaxChainCertificates: policy.MaxChainCertificates,
		MaxChainBytes:        policy.MaxChainBytes,
		MaxNameWork:          policy.MaxNameWork,
		MaxPolicyWork:        policy.MaxPolicyWork,
		Limits:               policy.Limits,
	}
	if policy.Mode == certificate.TrustPKIX {
		trust.Roots = roots
	}
	for _, item := range policy.RevokedRanges {
		start, okStart := new(big.Int).SetString(item.Start, 10)
		end, okEnd := new(big.Int).SetString(item.End, 10)
		if !okStart || !okEnd || start.String() != item.Start || end.String() != item.End {
			return certificate.Trust{}, errInput
		}
		trust.RevokedRanges = append(trust.RevokedRanges,
			certificate.SerialRange{Start: start, End: end})
	}
	if trust.Validate() != nil {
		return certificate.Trust{}, errInput
	}
	return trust, nil
}

func parseTrustPolicy(data []byte, maxBytes int) (TrustPolicy, error) {
	var policy TrustPolicy
	if maxBytes <= 0 || len(data) > maxBytes || !boundedJSONDepth(data, 8) {
		return TrustPolicy{}, errInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) == 0 || decoder.Decode(&policy) != nil ||
		decoder.Decode(new(any)) != io.EOF {
		return TrustPolicy{}, errInput
	}
	canonical, err := json.Marshal(policy)
	if err != nil || !bytes.Equal(data, canonical) {
		return TrustPolicy{}, errInput
	}
	return policy, nil
}

// The format has a fixed nesting structure. Reject deeper input before the
// general JSON decoder allocates nested values or performs duplicate work.
func boundedJSONDepth(data []byte, limit int) bool {
	depth := 0
	inString := false
	escaped := false
	for _, octet := range data {
		if inString {
			if escaped {
				escaped = false
			} else if octet == '\\' {
				escaped = true
			} else if octet == '"' {
				inString = false
			}
			continue
		}
		switch octet {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > limit {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && !inString && !escaped
}

// ValidateTrustPolicyForIdentity additionally binds the decoded CA, log,
// mirror and cosigner keys to the independently configured store identity.
// maxBytes is required and is checked before JSON allocation.
func ValidateTrustPolicyForIdentity(identity string,
	maxBytes int,
) func([]byte) error {
	return func(data []byte) error {
		trust, err := DecodeTrustPolicy(data, time.Now().UTC(), maxBytes)
		if err != nil {
			return err
		}
		actual, err := certificate.TrustStateIdentity(trust)
		if err != nil || actual != identity {
			return errInput
		}
		return nil
	}
}
