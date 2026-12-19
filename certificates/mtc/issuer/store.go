// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// LogEntries owns the exact append, the published prefix and its proofs.
type LogEntries interface {
	State() (checkpoint.State, error)
	Published() (checkpoint.State, error)
	RootAt(uint64) (merkle.Hash, error)
	RangeHash(uint64, uint64) (merkle.Hash, error)
	InclusionProof(uint64, uint64, uint64) ([]merkle.Hash, error)
	SubtreeConsistencyProof(uint64, uint64, uint64) ([]merkle.Hash, error)
	Entry(uint64) ([]byte, error)
	IssuancePayload([32]byte) (uint64, []byte, error)
	PublicationInterval(uint64) (uint64, uint64, error)
	LookupIssuance([32]byte, int, int) (uint64, []byte, []byte, bool, error)
	AppendAuthorizedIssuance([32]byte,
		func(uint64) ([]byte, []byte, error),
		func(uint64, []byte) error) (uint64, error)
	AppendFencedIssuance(effect.Claimer, effect.Claim, [32]byte,
		uint64, []byte, []byte) (uint64, error)
}

// CompletedCertificates binds one issued DER and serial to the append intent.
type CompletedCertificates interface {
	CompletedCertificate([32]byte, int) ([]byte, bool, error)
	ReadCompletedCertificateFenced(effect.Claimer, [32]byte, uint64, int) (
		[]byte, effect.Claim, bool, error)
	SaveCompletedCertificate([32]byte, uint64, []byte, int) ([]byte, error)
	SaveCompletedCertificateFenced(effect.Claimer, [32]byte, uint64,
		[]byte, int) ([]byte, effect.Claim, error)
	ContainsCompletedSerial(uint64) (bool, error)
	MatchesCompletedCertificate(uint64, []byte) (bool, error)
}

// ACMEOrderBindings provides bounded order discovery for reconciliation.
type ACMEOrderBindings interface {
	BindACMEOrder(ledger.ACMEOrderRef, int) error
	ACMEOrdersAfter([32]byte, int) ([]ledger.ACMEOrderRef, error)
	ACMEOrderByRequestID([32]byte) (ledger.ACMEOrderRef, bool, error)
	ACMEOrderSubmitted([32]byte) (bool, error)
	ForgetACMEOrder(ledger.ACMEOrderRef) error
}

// Landmarks allocates and reads published relative-certificate anchors.
type Landmarks interface {
	AllocateLandmark(time.Time, time.Duration, time.Duration,
		ledger.EntryExpiry) (ledger.Landmark, error)
	AllocateLandmarkFenced(time.Time, time.Duration, time.Duration, uint64,
		ledger.EntryExpiry, effect.Claimer) (ledger.Landmark, bool, error)
	FirstLandmarkAfter(uint64) (ledger.Landmark, error)
	LandmarkPair(uint64) (ledger.Landmark, ledger.Landmark, error)
}

// Log combines only the journal capabilities needed to finish an authorized
// issuance. The implementation owns transaction boundaries and exact replay.
type Log interface {
	LogEntries
	CompletedCertificates
	ACMEOrderBindings
	Landmarks
}

// SigningView owns CA signatures in a separate restoration domain. It must
// return the exact prior result during recovery without another signing call.
type SigningView interface {
	State() (checkpoint.State, bool, error)
	FencedPublicKeyBytes() []byte
	SignSubtree(context.Context, uint64, uint64, merkle.Hash,
		[]merkle.Hash) (cosign.Signature, error)
	SignSubtreeFenced(context.Context, effect.Claimer, uint64, uint64,
		merkle.Hash, []merkle.Hash) (cosign.Signature, effect.Claim, error)
	SignDirectCRL(*x509.Certificate, *x509.RevocationList) ([]byte, error)
	SignDirectCRLFenced(effect.Claimer, *x509.Certificate,
		*x509.RevocationList, int, int) ([]byte, error)
}

var _ Log = (*ledger.Journal)(nil)
var _ Log = (*ledger.NoSQLJournal)(nil)
var _ CompletedCertificates = (*ledger.NoSQLJournal)(nil)
var _ ACMEOrderBindings = (*ledger.NoSQLJournal)(nil)
var _ Landmarks = (*ledger.NoSQLJournal)(nil)
var _ SigningView = (*cosign.View)(nil)
var _ SigningView = (*cosign.NoSQLView)(nil)

func nilStore(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
