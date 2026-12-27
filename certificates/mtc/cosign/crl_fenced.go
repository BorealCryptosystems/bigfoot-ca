// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// DirectCRLSignEffectKind is distinct from checkpoint and subtree signatures.
const DirectCRLSignEffectKind byte = 13

var directCRLBucket = []byte("fenced-direct-crl-v1")

type directCRLEntry struct {
	Serial    string
	RevokedAt int64
	Reason    int
}

type directCRLInput struct {
	Origin      string
	IssuerHash  [32]byte
	SignerHash  [32]byte
	Number      string
	ThisUpdate  int64
	NextUpdate  int64
	Algorithm   x509.SignatureAlgorithm
	Revocations []directCRLEntry
}

type directCRLResult struct {
	Version int      `json:"version"`
	Number  string   `json:"number"`
	DERHash [32]byte `json:"derHash"`
	Length  int      `json:"length"`
}

// The admitted template contains only a 64-bit serial, one ASN.1 time and
// the optional reason extension per entry. Sixty-four bytes exceed their
// combined DER encodings, including sequence length headers. The fixed
// allowance exceeds the CRL's version, algorithms, dates, number, authority
// key identifier and enclosing headers; issuer name and signature are added
// separately. A configured bound that cannot fit this upper bound is refused
// before the one-shot claim and HSM call. The exact DER is checked afterward.
func preflightDirectCRLSize(issuer *x509.Certificate,
	entries int, maxBytes int,
) error {
	if issuer == nil || entries < 0 || maxBytes <= 0 {
		return effect.ErrInvalid
	}
	const fixedDERAllowance = 512
	const maxEntryDERBytes = 64
	fixed := fixedDERAllowance + mldsa.MLDSA44SignatureSize
	if maxBytes < fixed ||
		len(issuer.RawSubject) > maxBytes-fixed ||
		len(issuer.SubjectKeyId) >
			maxBytes-fixed-len(issuer.RawSubject) {
		return effect.ErrInvalid
	}
	remaining := maxBytes - fixed - len(issuer.RawSubject) -
		len(issuer.SubjectKeyId)
	if entries > remaining/maxEntryDERBytes {
		return effect.ErrInvalid
	}
	return nil
}

func (v *View) directCRLClaim(generation uint64,
	issuer *x509.Certificate, list *x509.RevocationList,
	maxBytes, maxEntries int,
) (effect.Claim, error) {
	if v == nil || !v.fenced {
		return effect.Claim{}, effect.ErrInvalid
	}
	return makeDirectCRLClaim(v.origin, v.signer, generation,
		issuer, list, maxBytes, maxEntries)
}

func makeDirectCRLClaim(origin string, signer *Signer,
	generation uint64, issuer *x509.Certificate,
	list *x509.RevocationList, maxBytes, maxEntries int,
) (effect.Claim, error) {
	if origin == "" || signer == nil ||
		signer.public == nil || generation == 0 ||
		issuer == nil || list == nil || list.Number == nil ||
		list.Number.Sign() < 0 || list.Number.BitLen() > 63 ||
		list.ThisUpdate.IsZero() || list.NextUpdate.IsZero() ||
		!list.NextUpdate.After(list.ThisUpdate) ||
		len(list.RevokedCertificateEntries) > maxEntries ||
		len(list.RevokedCertificates) != 0 ||
		len(list.ExtraExtensions) != 0 ||
		len(list.Extensions) != 0 ||
		maxBytes <= 0 || maxEntries <= 0 ||
		!issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return effect.Claim{}, effect.ErrInvalid
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.public)
	if err != nil || !bytes.Equal(spki, issuer.RawSubjectPublicKeyInfo) {
		return effect.Claim{}, effect.ErrInvalid
	}
	input := directCRLInput{
		Origin:     origin,
		IssuerHash: sha256.Sum256(issuer.Raw),
		SignerHash: sha256.Sum256(spki),
		Number:     list.Number.String(),
		ThisUpdate: list.ThisUpdate.UTC().Unix(),
		NextUpdate: list.NextUpdate.UTC().Unix(),
		Algorithm:  list.SignatureAlgorithm,
		Revocations: make([]directCRLEntry, 0,
			len(list.RevokedCertificateEntries)),
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 ||
			entry.SerialNumber.BitLen() > 64 ||
			entry.RevocationTime.IsZero() ||
			entry.ReasonCode < 0 || entry.ReasonCode > 10 ||
			len(entry.Extensions) != 0 || len(entry.ExtraExtensions) != 0 {
			return effect.Claim{}, effect.ErrInvalid
		}
		input.Revocations = append(input.Revocations, directCRLEntry{
			Serial:    entry.SerialNumber.String(),
			RevokedAt: entry.RevocationTime.UTC().Unix(),
			Reason:    entry.ReasonCode,
		})
	}
	digest, err := effect.PayloadDigest(DirectCRLSignEffectKind, input)
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-direct-crl-sign/v1\x00"))
	_, _ = h.Write(digest[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       DirectCRLSignEffectKind,
	}, nil
}

func exactDirectCRL(der []byte, issuer *x509.Certificate,
	list *x509.RevocationList, maxBytes int,
) error {
	if len(der) == 0 || len(der) > maxBytes {
		return ErrView
	}
	parsed, err := x509.ParseRevocationList(der)
	if err != nil || parsed.CheckSignatureFrom(issuer) != nil ||
		parsed.Number == nil || parsed.Number.Cmp(list.Number) != 0 ||
		!bytes.Equal(parsed.RawIssuer, issuer.RawSubject) ||
		parsed.ThisUpdate.UTC().Unix() != list.ThisUpdate.UTC().Unix() ||
		parsed.NextUpdate.UTC().Unix() != list.NextUpdate.UTC().Unix() ||
		len(parsed.RevokedCertificateEntries) !=
			len(list.RevokedCertificateEntries) {
		return ErrView
	}
	for i, entry := range parsed.RevokedCertificateEntries {
		expected := list.RevokedCertificateEntries[i]
		if entry.SerialNumber == nil || expected.SerialNumber == nil ||
			entry.SerialNumber.Cmp(expected.SerialNumber) != 0 ||
			entry.RevocationTime.UTC().Unix() !=
				expected.RevocationTime.UTC().Unix() ||
			entry.ReasonCode != expected.ReasonCode {
			return ErrView
		}
	}
	return nil
}

func (v *View) readDirectCRL(claim effect.Claim,
	issuer *x509.Certificate, list *x509.RevocationList,
	maxBytes int,
) ([]byte, []byte, bool, bool, error) {
	var der []byte
	var local effect.Result
	var found bool
	err := v.readLimit(maxBytes, func(tx database.ReadTransaction) error {
		var err error
		local, found, err = effect.LookupTransaction(tx, claim.ID)
		if err != nil || !found {
			return err
		}
		if local.Claim != claim {
			return effect.ErrConflict
		}
		bucket := directCRLBucket
		storedCRL, storedCRLErr := viewRecord(tx, bucket, claim.ID[:])
		if storedCRLErr != nil {
			return storedCRLErr
		}
		if raw := storedCRL; raw != nil {
			if len(raw) == 0 || len(raw) > maxBytes {
				return ErrView
			}
			der = bytes.Clone(raw)
		}
		return nil
	})
	if err != nil || !found {
		return nil, nil, found, false, err
	}
	if !local.Complete || len(der) == 0 {
		return nil, nil, true, false, effect.ErrUnresolved
	}
	if err := exactDirectCRL(der, issuer, list, maxBytes); err != nil {
		return nil, nil, true, false, err
	}
	want, err := json.Marshal(directCRLResult{
		Version: 1, Number: list.Number.String(),
		DERHash: sha256.Sum256(der), Length: len(der),
	})
	if err != nil || !bytes.Equal(want, local.Bytes) {
		return nil, nil, true, false, ErrView
	}
	return der, want, true, true, nil
}

// SignDirectCRLFenced signs one exact direct CRL only after a durable SQL
// claim and a local one-shot intent. An uncertain HSM result is never retried.
func (v *View) SignDirectCRLFenced(effects effect.Claimer,
	issuer *x509.Certificate, list *x509.RevocationList,
	maxBytes, maxEntries int,
) ([]byte, error) {
	if v == nil || !v.fenced || v.db == nil || effects == nil ||
		effects.Generation() == 0 || issuer == nil || list == nil ||
		list.Number == nil {
		return nil, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	claim, err := v.directCRLClaim(effects.Generation(), issuer,
		list, maxBytes, maxEntries)
	if err != nil {
		return nil, err
	}
	if err := preflightDirectCRLSize(issuer,
		len(list.RevokedCertificateEntries), maxBytes); err != nil {
		return nil, err
	}
	if reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	}); ok {
		historical, historicalResult, historicalErr :=
			reader.CompletedEffect(claim.ID)
		if historicalErr == nil {
			if historical.ID != claim.ID ||
				historical.Kind != claim.Kind ||
				historical.Digest != claim.Digest {
				return nil, effect.ErrConflict
			}
			der, localResult, _, localComplete, err :=
				v.readDirectCRL(historical, issuer, list, maxBytes)
			if err != nil || !localComplete ||
				!bytes.Equal(localResult, historicalResult) {
				return nil, errors.Join(err, effect.ErrConflict)
			}
			return der, nil
		}
	}
	stored, complete, resultErr := effects.Result(claim)
	der, localResult, localFound, localComplete, localErr :=
		v.readDirectCRL(claim, issuer, list, maxBytes)
	if localErr != nil && (!errors.Is(localErr, effect.ErrUnresolved) ||
		!localFound) {
		return nil, localErr
	}
	if complete {
		if resultErr != nil || !localComplete ||
			!bytes.Equal(stored, localResult) {
			return nil, effect.ErrConflict
		}
		return der, nil
	}
	if resultErr == nil {
		if !localComplete {
			return nil, effect.ErrUnresolved
		}
		if err := effects.Complete(claim, localResult); err != nil {
			return nil, err
		}
		return der, nil
	}
	if localFound {
		return nil, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return nil, errors.Join(resultErr, err)
	}
	var first bool
	err = v.writeLimit(maxBytes, func(tx database.WriteTransaction) error {
		if _, err := createViewTable(tx, directCRLBucket); err != nil {
			return err
		}
		_, first, err = effect.BeginTransaction(tx, claim)
		return err
	})
	if err != nil || !first {
		return nil, errors.Join(err, effect.ErrUnresolved)
	}
	der, err = x509.CreateRevocationList(rand.Reader, list, issuer,
		v.signer.private)
	if err != nil || exactDirectCRL(der, issuer, list, maxBytes) != nil {
		return nil, errors.Join(err, ErrView)
	}
	result, err := json.Marshal(directCRLResult{
		Version: 1, Number: list.Number.String(),
		DERHash: sha256.Sum256(der), Length: len(der),
	})
	if err != nil {
		return nil, err
	}
	if err := v.writeLimit(maxBytes, func(tx database.WriteTransaction) error {
		bucket := directCRLBucket
		storedCRL, storedCRLErr := viewRecord(tx, bucket, claim.ID[:])
		if storedCRLErr != nil {
			return storedCRLErr
		}
		if storedCRL != nil {
			return ErrView
		}
		if err := tx.Set(bucket, claim.ID[:], der); err != nil {
			return err
		}
		return effect.CompleteTransaction(tx, claim, result)
	}); err != nil {
		return nil, err
	}
	if err := effects.Complete(claim, result); err != nil {
		return nil, err
	}
	return der, nil
}
