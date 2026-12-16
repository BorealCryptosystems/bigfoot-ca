// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"io"
	"math/big"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// PublicTrustPolicyV2 is an out-of-band pinned trust document. It deliberately
// has no CRL DER field: each public validation fetches and verifies a current
// CRL from the exact pinned URL before constructing certificate.Trust.
type PublicTrustPolicyV2 struct {
	FormatVersion        uint8
	PolicyVersion        uint64
	ExpiresAt            int64
	CAPrefixURL          string
	MirrorPrefixURL      string
	CRLURL               string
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
	MaxCRLBytes          int
	MaxCRLEntries        int
	CACertificateDER     []byte
	IntermediateDER      [][]byte
	RootsDER             [][]byte
	TransportRootsDER    [][]byte
	MaxChainCertificates int
	MaxChainBytes        int
	MaxNameWork          int
	MaxPolicyWork        int
	Limits               certificate.Limits
}

// EncodePublicTrustPolicyV2 writes a canonical public document only when all
// structural and issuer bindings pass the same decoder used by relying parties.
func EncodePublicTrustPolicyV2(policy PublicTrustPolicyV2, now time.Time,
	maxBytes int,
) ([]byte, error) {
	encoded, err := json.Marshal(policy)
	if err != nil {
		return nil, errInput
	}
	if _, _, err := DecodePublicTrustPolicyV2(encoded, now, maxBytes); err != nil {
		return nil, err
	}
	return encoded, nil
}

// ValidatePublicTrustPolicyForIdentity is the validator for the independent
// trust-state files. The version and identity are approved out of band.
func ValidatePublicTrustPolicyForIdentity(identity string,
	version uint64, maxBytes int,
) truststate.Validator {
	return func(data []byte) error {
		policy, trust, err := DecodePublicTrustPolicyV2(data,
			time.Now().UTC(), maxBytes)
		if err != nil || policy.PolicyVersion != version {
			return errInput
		}
		actual, err := certificate.TrustStateIdentity(trust)
		if err != nil || actual != identity {
			return errInput
		}
		return nil
	}
}

func canonicalPublicURL(value string, prefix bool) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Opaque != "" || parsed.RawPath != "" ||
		parsed.String() != value || parsed.Path == "" ||
		path.Clean(parsed.Path) != parsed.Path || strings.HasSuffix(parsed.Path, "/") {
		return false
	}
	return !prefix || parsed.Path != "/"
}

func publicCAAdvertisesPrefix(der []byte, prefix string) bool {
	issuer, err := x509.ParseCertificate(der)
	if err != nil || !issuer.IsCA {
		return false
	}
	for _, extension := range issuer.Extensions {
		if extension.Id.String() != C2SPPrefixURLOID || extension.Critical {
			continue
		}
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != 0 ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
			return false
		}
		found := false
		for len(sequence.Bytes) > 0 {
			var item asn1.RawValue
			sequence.Bytes, err = asn1.Unmarshal(sequence.Bytes, &item)
			if err != nil || item.Class != 0 || item.Tag != asn1.TagIA5String ||
				item.IsCompound || !canonicalPublicURL(string(item.Bytes), true) {
				return false
			}
			if string(item.Bytes) == prefix {
				found = true
			}
		}
		return found
	}
	return false
}

// DecodePublicTrustPolicyV2 validates the bounded canonical document and its
// configured identities before network access. The returned Trust has no CRL
// and is unusable for certificate verification until WithVerifiedCRL succeeds.
func DecodePublicTrustPolicyV2(data []byte, now time.Time,
	maxBytes int,
) (PublicTrustPolicyV2, certificate.Trust, error) {
	var policy PublicTrustPolicyV2
	if maxBytes <= 0 || len(data) == 0 || len(data) > maxBytes ||
		!boundedJSONDepth(data, 8) || now.IsZero() {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || decoder.Decode(new(any)) != io.EOF {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	canonical, err := json.Marshal(policy)
	if err != nil || !bytes.Equal(data, canonical) ||
		policy.FormatVersion != 2 || policy.PolicyVersion == 0 ||
		policy.ExpiresAt <= now.Unix() ||
		!canonicalPublicURL(policy.CAPrefixURL, true) ||
		!canonicalPublicURL(policy.MirrorPrefixURL, true) ||
		!canonicalPublicURL(policy.CRLURL, false) ||
		policy.CAPrefixURL == policy.MirrorPrefixURL ||
		policy.MaxCRLBytes <= 0 || policy.MaxCRLEntries <= 0 ||
		policy.Mode != certificate.TrustPKIX ||
		!publicCAAdvertisesPrefix(policy.CACertificateDER,
			policy.CAPrefixURL) {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), policy.CAPublic)
	if err != nil {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	if _, err := certificate.ValidateRevocationIssuer(
		policy.CACertificateDER, policy.CAID, caPublic); err != nil {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), policy.MirrorPublic)
	if err != nil {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	roots, err := rootPool(policy.RootsDER)
	if err != nil || len(policy.RootsDER) == 0 {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	if _, err := rootPool(policy.TransportRootsDER); err != nil ||
		len(policy.TransportRootsDER) == 0 {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	trust := certificate.Trust{
		Mode: policy.Mode, CAID: policy.CAID, MirrorID: policy.MirrorID,
		LogNumber: policy.LogNumber, CAPublic: caPublic,
		MirrorPublic: mirrorPublic, Now: now, Purpose: policy.Purpose,
		DNSName: policy.DNSName, MaxRevokedRanges: policy.MaxRevokedRanges,
		Revocation:  certificate.RevocationByPolicyNotRequired,
		MaxCRLBytes: policy.MaxCRLBytes, MaxCRLEntries: policy.MaxCRLEntries,
		CACertificateDER: policy.CACertificateDER,
		IntermediateDER:  policy.IntermediateDER, Roots: roots,
		MaxChainCertificates: policy.MaxChainCertificates,
		MaxChainBytes:        policy.MaxChainBytes,
		MaxNameWork:          policy.MaxNameWork,
		MaxPolicyWork:        policy.MaxPolicyWork, Limits: policy.Limits,
	}
	for _, item := range policy.RevokedRanges {
		start, okStart := new(big.Int).SetString(item.Start, 10)
		end, okEnd := new(big.Int).SetString(item.End, 10)
		if !okStart || !okEnd || start.String() != item.Start ||
			end.String() != item.End {
			return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
		}
		trust.RevokedRanges = append(trust.RevokedRanges,
			certificate.SerialRange{Start: start, End: end})
	}
	if trust.Validate() != nil {
		return PublicTrustPolicyV2{}, certificate.Trust{}, errInput
	}
	return policy, trust, nil
}

// withPublicCRL is called only after the public reader has checked the CRL
// issuer, signature, validity interval and durable high water.
func withPublicCRL(trust certificate.Trust, der []byte) (certificate.Trust, error) {
	trust.CRLDER = append([]byte(nil), der...)
	trust.Revocation = certificate.RevocationCRLRequired
	if trust.Validate() != nil {
		return certificate.Trust{}, errInput
	}
	return trust, nil
}
