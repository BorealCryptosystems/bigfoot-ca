// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ErrClassicFinalizationPrecondition is a proven, durable refusal before the
// one-use signing claim. Storage failures and unknown outcomes use other errors.
var ErrClassicFinalizationPrecondition = errors.New("classic finalization precondition failed")

// ClassicSQLFinalizerOwner is created by the authority at startup and never
// obtained from an ACME request. The nonce is a process capability; callers
// must not log or serialize it outside the protected SQL store.
type ClassicSQLFinalizerOwner struct {
	ID         string
	Generation uint64
	Nonce      [32]byte
}

// ClassicSQLCSR has exactly one of the supported signed request forms.
type ClassicSQLCSR interface {
	classicSQLCSR()
	RawDER() []byte
}

// ClassicX509CSR binds a verified X.509 CSR to a SQL finalization intent.
type ClassicX509CSR struct {
	DER []byte
}

func (ClassicX509CSR) classicSQLCSR() {}
func (csr ClassicX509CSR) RawDER() []byte {
	return csr.DER
}

// RoutedSignatureCSR retains a verified signed request for an issuer-bound
// order. Its full subject key and exact issuer are checked independently.
// Only a journal carrying the order's registry assignment may reserve it.
type RoutedSignatureCSR struct{ DER []byte }

func (RoutedSignatureCSR) classicSQLCSR()     {}
func (csr RoutedSignatureCSR) RawDER() []byte { return bytes.Clone(csr.DER) }

// ClassicMixedCSR requires exactly one composite role. The signed request
// pins the subject and the intent separately pins the issuer DER.
type ClassicMixedCSR struct{ DER []byte }

func (ClassicMixedCSR) classicSQLCSR()     {}
func (csr ClassicMixedCSR) RawDER() []byte { return bytes.Clone(csr.DER) }

// ClassicCompositeCSR binds a verified two-signature composite CSR and its
// immutable subject profile to a SQL finalization intent.
type ClassicCompositeCSR struct {
	DER     []byte
	Profile composite.Profile
}

func (ClassicCompositeCSR) classicSQLCSR() {}
func (csr ClassicCompositeCSR) RawDER() []byte {
	return csr.DER
}

// ClassicSQLFinalizationIntent is reserved atomically with the order status
// and the issuer/serial uniqueness index before the native signer is called.
type ClassicSQLFinalizationIntent struct {
	OrderID           string
	AccountID         string
	ProvisionerID     string
	CSR               ClassicSQLCSR
	IssuerFingerprint [sha256.Size]byte
	Serial            string
	Owner             ClassicSQLFinalizerOwner
}

// ClassicSQLSignedResult is written by the authority's post-sign callback
// before its CA certificate store. ChainDER is leaf first and includes the
// exact intermediates used for issuance.
type ClassicSQLSignedResult struct {
	OrderID             string
	AccountID           string
	ProvisionerID       string
	CSRHash             [sha256.Size]byte
	IssuerFingerprint   [sha256.Size]byte
	Serial              string
	Owner               ClassicSQLFinalizerOwner
	IntentDigest        [sha256.Size]byte
	ChainDER            [][]byte
	CertificateDataJSON []byte
}

// ClassicSQLRecoveredResult is a read-only view of a durable signed result.
// It includes the original signed CSR so recovery can verify the leaf again
// without a client retry. It carries no owner capability.
type ClassicSQLRecoveredResult struct {
	OrderID             string
	AccountID           string
	ProvisionerID       string
	CSR                 ClassicSQLCSR
	CSRHash             [sha256.Size]byte
	IssuerFingerprint   [sha256.Size]byte
	Serial              string
	IntentDigest        [sha256.Size]byte
	ChainDER            [][]byte
	CertificateDataJSON []byte
	// SQL claim-based results leave this historical observation false.
	// It does not decide whether a result may be published.
	CompletedBeforeExpiry bool
}
