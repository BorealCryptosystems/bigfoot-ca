// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// AllocateLandmark records a published tree boundary. It uses the exact
// notAfter of every newly covered certificate entry, so the configured
// lifetime is a minimum allocation horizon rather than an unchecked claim.
func (issuer *Issuer) AllocateLandmark(now time.Time,
	cadence, maxLifetime time.Duration,
) (ledger.Landmark, error) {
	if issuer == nil || issuer.effects != nil {
		return ledger.Landmark{}, ErrInvalid
	}
	return issuer.journal.AllocateLandmark(now, cadence, maxLifetime,
		certificate.EntryExpiry)
}

// AllocateLandmarkFenced records an exact published boundary under the
// authority's one-shot SQL claim. An old local allocation is reconciled
// before a new interval can be considered.
func (issuer *Issuer) AllocateLandmarkFenced(now time.Time,
	cadence, maxLifetime time.Duration, maxScanEntries uint64,
) (ledger.Landmark, bool, error) {
	if issuer == nil || issuer.effects == nil ||
		issuer.effects.Generation() == 0 || maxScanEntries == 0 {
		return ledger.Landmark{}, false, effect.ErrInvalid
	}
	return issuer.journal.AllocateLandmarkFenced(now, cadence,
		maxLifetime, maxScanEntries, certificate.EntryExpiry, issuer.effects)
}

// CompleteLandmarkRelative creates the optional compact form for the first
// landmark covering this already authorized request. The standalone form is
// validated first; its durable TBS and log entry are reused. A fenced SQL
// read must not acquire a new signature claim after ACME has reconciled the
// completed order and removed its temporary journal binding.
// A missing landmark returns ErrPending without an implicit format change.
func (issuer *Issuer) CompleteLandmarkRelative(ctx context.Context,
	requestID [32]byte, now time.Time,
) ([]byte, error) {
	if issuer == nil || ctx == nil || now.IsZero() {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	index, tbs, err := issuer.journal.IssuancePayload(requestID)
	if err != nil {
		return nil, err
	}
	if issuer.effects == nil {
		if _, err := issuer.Complete(ctx, requestID, now); err != nil {
			return nil, err
		}
	} else {
		completed, found, err := issuer.journal.CompletedCertificate(
			requestID, issuer.trust.Limits.MaxCertificateBytes)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, ErrPending
		}
		if _, err := issuer.validateStoredCompleted(ctx, completed, tbs, index,
			now); err != nil {
			return nil, err
		}
	}
	return issuer.assembleLandmarkRelative(index, tbs, now)
}

// StoredLandmarkRelative reconstructs the compact form of an already completed
// certificate without signing, acquiring an effect claim or persisting data.
// Missing completion or landmark returns ErrPending. The stored standalone
// certificate and immutable entry are verified before assembling the proof.
func (issuer *Issuer) StoredLandmarkRelative(ctx context.Context,
	requestID [32]byte, now time.Time,
) ([]byte, error) {
	if issuer == nil || ctx == nil || requestID == [32]byte{} || now.IsZero() {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var standalone []byte
	var found bool
	var err error
	if issuer.effects == nil {
		standalone, found, err = issuer.VerifiedStoredACMECertificate(ctx, requestID, now)
	} else {
		standalone, _, found, err = issuer.VerifiedHistoricalACMECertificate(ctx, requestID, now)
	}
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrPending
	}
	leaf, err := x509.ParseCertificate(standalone)
	if err != nil || leaf.SerialNumber == nil {
		return nil, ErrInvalid
	}
	index := leaf.SerialNumber.Uint64() & merkle.MaxTreeSize
	if _, err := issuer.validateStoredCompleted(ctx, standalone, leaf.RawTBSCertificate, index, now); err != nil {
		return nil, err
	}
	result, err := issuer.assembleLandmarkRelative(index, leaf.RawTBSCertificate, now)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// MatchesCompletedRelative reconstructs a previously issued alternate without
// calling Complete, acquiring a claim, or creating a signature. Only the exact
// verified standalone stored for this request can authorize reconstruction.
// A match proves representation identity, not permission to revoke.
func (issuer *Issuer) MatchesCompletedRelative(ctx context.Context, requestID [32]byte,
	standalone, relative []byte, now time.Time,
) (bool, error) {
	if issuer == nil || ctx == nil || ctx.Err() != nil || now.IsZero() || requestID == [32]byte{} {
		return false, ErrInvalid
	}
	if len(standalone) == 0 || len(relative) == 0 ||
		len(standalone) > issuer.trust.Limits.MaxCertificateBytes ||
		len(relative) > issuer.trust.Limits.MaxCertificateBytes {
		return false, nil
	}
	var completed []byte
	var found bool
	var err error
	if issuer.effects == nil {
		completed, found, err = issuer.VerifiedStoredACMECertificate(ctx, requestID, now)
	} else {
		completed, _, found, err = issuer.VerifiedHistoricalACMECertificate(ctx, requestID, now)
	}
	if err != nil || !found || !bytes.Equal(completed, standalone) {
		return false, err
	}
	// Both historical readers have checked the exact TBS and serial
	// against the journal. Reuse these verified bytes without a second
	// request lookup. The low 48 serial bits carry the leaf index.
	leaf, err := x509.ParseCertificate(completed)
	if err != nil || leaf.SerialNumber == nil {
		return false, ErrInvalid
	}
	index := leaf.SerialNumber.Uint64() & merkle.MaxTreeSize
	expected, err := issuer.assembleLandmarkRelative(index, leaf.RawTBSCertificate, now)
	if err == ErrPending {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return bytes.Equal(expected, relative), nil
}

// assembleLandmarkRelative is shared by alternate delivery and read-only
// revocation checks. The caller has verified the completed standalone.
func (issuer *Issuer) assembleLandmarkRelative(index uint64, tbs []byte,
	now time.Time,
) ([]byte, error) {
	landmark, err := issuer.journal.FirstLandmarkAfter(index)
	if err == ledger.ErrLandmarkPending {
		return nil, ErrPending
	}
	if err != nil {
		return nil, err
	}
	if !landmark.ActiveAt(now) {
		return nil, ErrPending
	}
	previous, current, err := issuer.journal.LandmarkPair(landmark.Number)
	if err != nil || current != landmark {
		return nil, ErrInvalid
	}
	left, right, err := merkle.Cover(previous.Size, current.Size)
	if err != nil {
		return nil, ErrInvalid
	}
	selected := left
	if index >= selected.End {
		selected = right
	}
	if index < selected.Start || index >= selected.End {
		return nil, ErrInvalid
	}
	entry, err := issuer.journal.Entry(index)
	if err != nil {
		return nil, err
	}
	expiry, err := certificate.EntryExpiry(entry)
	if err != nil || expiry > landmark.Expires {
		return nil, ErrInvalid
	}
	expected, err := certificate.EntryFromTBS(tbs, nil)
	if err != nil || !bytes.Equal(expected, entry) {
		return nil, ErrInvalid
	}
	hash, err := issuer.journal.RangeHash(selected.Start, selected.End)
	if err != nil {
		return nil, err
	}
	proof, err := issuer.journal.InclusionProof(selected.Start,
		selected.End, index)
	if err != nil || !merkle.VerifyInclusion(selected.Start, selected.End,
		index, merkle.LeafHash(entry), proof, hash) {
		return nil, ErrInvalid
	}
	return certificate.Assemble(tbs, merkle.Proof{
		Subtree: selected, Inclusion: proof,
	}, issuer.trust.Limits)
}

// LandmarkNumberForRequest identifies the first allocated landmark covering
// one durable issuance. It is used to describe, not authorize, the alternate
// certificate. The completion path verifies that landmark independently.
func (issuer *Issuer) LandmarkNumberForRequest(requestID [32]byte) (uint64, error) {
	if issuer == nil || requestID == [32]byte{} {
		return 0, ErrInvalid
	}
	index, _, err := issuer.journal.IssuancePayload(requestID)
	if err != nil {
		return 0, err
	}
	landmark, err := issuer.journal.FirstLandmarkAfter(index)
	if err == ledger.ErrLandmarkPending {
		return 0, ErrPending
	}
	if err != nil {
		return 0, err
	}
	return landmark.Number, nil
}
