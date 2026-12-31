// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/url"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// GenerationLogRange is an inclusive interval of nonzero log numbers.
type GenerationLogRange struct {
	First uint16
	Last  uint16
}

// GenerationValidation describes validation provenance for the whole document.
// Local validation has no service origin or role. Delegation requires the
// independently approved HTTPS origin and subtree-validation-authority role.
// Neither this descriptor nor a decoded document proves actual validation.
type GenerationValidation struct {
	Mode   string
	Origin string `json:",omitempty"`
	Role   string `json:",omitempty"`
}

// GenerationCosigner is a public, independently approved quorum participant.
type GenerationCosigner struct {
	ID        []byte
	Role      string
	Algorithm string
	Public    []byte
	Required  bool
}

// GenerationSerialRange is half-open. End is canonical unsigned decimal and
// may equal 18446744073709551616 (2^64); Start is a uint64 serial number.
type GenerationSerialRange struct {
	Start uint64
	End   string
}

// TrustGenerationV1 is a complete replacement policy for one pinned CA
// instance. It contains no private keys, per-subtree cosigner history or CRL
// bytes. PolicyVersion is the source version, not a local increment count.
// Parsing this document does not approve or validate its subtree roots.
type TrustGenerationV1 struct {
	FormatVersion        uint8
	Instance             TrustInstancePin
	PolicyVersion        uint64
	ExpiresAt            int64
	Distribution         string
	Resolution           *CheckpointResolution `json:",omitempty"`
	Continuity           *ContinuityPolicy     `json:",omitempty"`
	Validation           GenerationValidation
	LogRange             GenerationLogRange
	Cosigners            []GenerationCosigner
	MinimumValid         int
	Logs                 []GenerationLog            `json:",omitempty"`
	LDP                  *ldp.RetrievalPolicy       `json:",omitempty"`
	Public               *GenerationPublicTransport `json:",omitempty"`
	Revocation           string
	RevokedRanges        []GenerationSerialRange `json:",omitempty"`
	MaxRevokedRanges     int
	MaxCRLBytes          int
	MaxCRLEntries        int
	Mode                 certificate.TrustMode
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

// EncodeTrustGenerationV1 returns owned canonical bytes after structural
// checks. It does not authenticate roots, approve a transition or write state.
func EncodeTrustGenerationV1(document TrustGenerationV1, now time.Time, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes-40 {
		return nil, ErrLimit
	}
	if err := document.validate(now); err != nil {
		return nil, err
	}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, ErrState
	}
	if _, err := DecodeTrustGenerationV1(data, now, maxBytes); err != nil {
		return nil, err
	}
	return data, nil
}

// DecodeTrustGenerationV1 performs bounded canonical decoding and validates
// structure. Expired policy metadata can be inspected; accepting a certificate
// or installing new trust requires separate current-status and proof checks.
func DecodeTrustGenerationV1(data []byte, now time.Time, maxBytes int) (TrustGenerationV1, error) {
	var document TrustGenerationV1
	if maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes-40 {
		return document, ErrLimit
	}
	if err := decodeCanonicalGenerationJSON(data, maxBytes, &document); err != nil {
		return TrustGenerationV1{}, err
	}
	if err := document.validate(now); err != nil {
		return TrustGenerationV1{}, err
	}
	return document, nil
}

func (document TrustGenerationV1) validate(now time.Time) error {
	if now.IsZero() || document.FormatVersion != 1 || document.PolicyVersion == 0 || document.ExpiresAt <= 0 ||
		document.LogRange.First == 0 || document.LogRange.Last < document.LogRange.First || document.Instance.validate() != nil {
		return ErrState
	}
	if r := document.Resolution; r != nil {
		if document.Validation.Mode != "local" || document.Continuity == nil || !document.AllowsSource("files") || !r.validRecord() || r.Conflict.Size == 0 || r.Resume.Log < document.LogRange.First || r.Resume.Log > document.LogRange.Last || r.Resume.Size > merkle.MaxTreeSize || r.Resume.Size == 0 && r.Resume.Root != merkle.EmptyHash() {
			return ErrState
		}
	}
	if err := document.validateSources(); err != nil {
		return err
	}
	switch document.Distribution {
	case "files", "trusted-update":
	case "none", "c2sp-private", "c2sp-public", "ldp-amendment-v3":
		if len(document.Logs) != 0 {
			return ErrState
		}
	default:
		return ErrState
	}
	if document.Validation.Mode != "local" && document.Validation.Mode != "delegated" ||
		document.Distribution == "files" && document.Validation.Mode != "local" ||
		document.Distribution == "trusted-update" && document.Validation.Mode != "delegated" {
		return ErrState
	}
	if document.Validation.Mode == "local" {
		if document.Validation.Origin != "" || document.Validation.Role != "" {
			return ErrState
		}
	} else {
		origin, err := url.Parse(document.Validation.Origin)
		if err != nil || !generationHTTPSURL(document.Validation.Origin, true) ||
			origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
			origin.Opaque != "" || origin.String() != document.Validation.Origin ||
			document.Validation.Role != "subtree-validation-authority" {
			return ErrState
		}
	}
	if document.AllowsSource("ldp-amendment-v3") {
		if document.LDP == nil || document.LDP.Validate() != nil {
			return ErrState
		}
	} else if document.LDP != nil {
		return ErrState
	}
	if document.AllowsSource("c2sp-public") {
		if document.Public == nil || document.Public.validate(document) != nil {
			return ErrState
		}
	} else if document.Public != nil {
		return ErrState
	}
	budget := generationRecordLimits{
		MaxHeads:  int(document.LogRange.Last) - int(document.LogRange.First) + 1,
		MaxRanges: document.MaxRevokedRanges,
	}
	if document.Continuity != nil {
		if _, err := budget.viewCapacity(nil); err != nil {
			return err
		}
	}
	if _, err := budget.maxBytes(); err != nil {
		return err
	}
	if err := document.validateLogs(now); err != nil {
		return err
	}
	policy, err := document.policyForLog(document.LogRange.First, now)
	if err != nil {
		return err
	}
	return policy.ValidateStructure()
}

func (document TrustGenerationV1) policyForLog(logNumber uint16, now time.Time) (certificate.GenericTrust, error) {
	var policy certificate.GenericTrust
	if logNumber < document.LogRange.First || logNumber > document.LogRange.Last || now.IsZero() {
		return policy, ErrState
	}
	ca, err := mldsa.NewPublicKey(mldsa.MLDSA44(), document.Instance.CAPublic)
	if err != nil {
		return policy, ErrState
	}
	revocation := certificate.RevocationUnspecified
	switch document.Revocation {
	case "crl":
		revocation = certificate.RevocationCRLRequired
	case "not-required":
		revocation = certificate.RevocationByPolicyNotRequired
	default:
		return policy, ErrState
	}
	ranges, err := document.serialRanges()
	if err != nil {
		return policy, err
	}
	var roots *x509.CertPool
	if document.Mode == certificate.TrustPKIX {
		if len(document.RootsDER) == 0 || document.MaxChainCertificates < 2 || len(document.RootsDER) > document.MaxChainCertificates {
			return policy, ErrState
		}
		roots = x509.NewCertPool()
		for _, der := range document.RootsDER {
			if len(der) == 0 || len(der) > document.MaxChainBytes {
				return policy, ErrLimit
			}
			root, err := x509.ParseCertificate(der)
			if err != nil {
				return policy, ErrState
			}
			roots.AddCert(root)
		}
	} else if len(document.RootsDER) != 0 {
		return policy, ErrState
	}
	if len(document.Cosigners) == 0 || len(document.Cosigners) > document.Limits.MaxCosignatures {
		return policy, ErrState
	}
	signers := make([]certificate.PolicyCosigner, len(document.Cosigners))
	for i, signer := range document.Cosigners {
		if signer.Algorithm != "ML-DSA-44" {
			return policy, ErrState
		}
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), signer.Public)
		if err != nil {
			return policy, ErrState
		}
		signers[i] = certificate.PolicyCosigner{
			ID: signer.ID, Role: signer.Role, Algorithm: signer.Algorithm,
			Public: public, Required: signer.Required,
		}
	}
	policy = certificate.GenericTrust{
		AuthorityID:   document.Instance.AuthorityID,
		PolicyVersion: document.PolicyVersion,
		ExpiresAt:     time.Unix(document.ExpiresAt, 0).UTC(),
		Cosigners:     signers,
		MinimumValid:  document.MinimumValid,
		Certificate: certificate.Trust{
			Mode: document.Mode, CAID: document.Instance.CAID, LogNumber: logNumber, CAPublic: ca,
			Now: now.UTC(), Purpose: document.Purpose, DNSName: document.DNSName,
			Revocation: revocation, RevokedRanges: ranges, MaxRevokedRanges: document.MaxRevokedRanges,
			MaxCRLBytes: document.MaxCRLBytes, MaxCRLEntries: document.MaxCRLEntries,
			CACertificateDER: document.CACertificateDER, IntermediateDER: document.IntermediateDER, Roots: roots,
			MaxChainCertificates: document.MaxChainCertificates, MaxChainBytes: document.MaxChainBytes,
			MaxNameWork: document.MaxNameWork, MaxPolicyWork: document.MaxPolicyWork, Limits: document.Limits,
		},
	}
	for _, log := range document.Logs {
		if log.Number == logNumber {
			policy.Landmarks = log.Retained
			break
		}
	}
	return policy, nil
}

func (document TrustGenerationV1) serialRanges() ([]certificate.SerialRange, error) {
	if document.MaxRevokedRanges < 0 || len(document.RevokedRanges) > document.MaxRevokedRanges {
		return nil, ErrLimit
	}
	ranges := make([]certificate.SerialRange, 0, len(document.RevokedRanges))
	var previousEnd *big.Int
	for _, interval := range document.RevokedRanges {
		start := new(big.Int).SetUint64(interval.Start)
		var end *big.Int
		if interval.End == "18446744073709551616" {
			end = new(big.Int).Lsh(big.NewInt(1), 64)
		} else {
			value, err := strconv.ParseUint(interval.End, 10, 64)
			if err != nil || strconv.FormatUint(value, 10) != interval.End {
				return nil, ErrState
			}
			end = new(big.Int).SetUint64(value)
		}
		if end.Cmp(start) <= 0 || previousEnd != nil && previousEnd.Cmp(start) >= 0 {
			return nil, ErrState
		}
		ranges = append(ranges, certificate.SerialRange{Start: start, End: end})
		previousEnd = end
	}
	return ranges, nil
}
