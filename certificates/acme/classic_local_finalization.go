// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// ErrClassicLocalSigningDenied marks a proven refusal before the one-use
// signing claim. Storage and uncertain COMMIT failures use other errors.
var ErrClassicLocalSigningDenied = errors.New("local signing precondition denied")

// ErrClassicLocalAbortUnproven preserves a processing order when a departure,
// result, or concurrent state change prevents a proof of safe abandonment.
// It never grants another signing attempt.
var ErrClassicLocalAbortUnproven = errors.New("absence of local signing departure is not proved")

// ClassicLocalFinalizationIntent binds the signed request, issuer and serial
// before the local CA can invoke its signer. The embedded store admits one
// writer and reserves the intent atomically with the processing order.
// Assignment must exactly match the stored order, including absence for an
// authority without a registry. It cannot be changed on retry. For bound
// orders, CertificateDataJSON is the immutable public provisioner attribution;
// it must be validated and persisted before dispatch, never reconstructed later.
type ClassicLocalFinalizationIntent struct {
	Assignment          *registry.Assignment
	CertificateDataJSON []byte
	OrderID             string
	AccountID           string
	ProvisionerID       string
	CSR                 ClassicSQLCSR
	IssuerFingerprint   [32]byte
	Serial              string
}

// ClassicLocalSignedResult is the exact chain and attribution returned by
// that one signing operation. ChainDER is leaf first.
type ClassicLocalSignedResult struct {
	// RegistryResult is mandatory for an issuer-bound order. Only a verified
	// authority observation can establish its completion time on recovery.
	RegistryResult      *authority.ObservedACMEResult `json:"-"`
	OrderID             string
	AccountID           string
	ProvisionerID       string
	CSRHash             [32]byte
	IssuerFingerprint   [32]byte
	Serial              string
	IntentDigest        [32]byte
	ChainDER            [][]byte
	CertificateDataJSON []byte
}

// ClassicLocalRecoveredResult carries a verified durable result for recovery
// without another call to the signer.
type ClassicLocalRecoveredResult struct {
	Assignment            *registry.Assignment
	OrderID               string
	AccountID             string
	ProvisionerID         string
	CSR                   ClassicSQLCSR
	CSRHash               [32]byte
	IssuerFingerprint     [32]byte
	Serial                string
	IntentDigest          [32]byte
	ChainDER              [][]byte
	CertificateDataJSON   []byte
	CompletedBeforeExpiry bool
}

// ClassicLocalValidationView uses the existing common certificate validation
// rules without exposing the SQL finalizer owner to a local ACME operation.
func ClassicLocalValidationView(result ClassicLocalRecoveredResult) ClassicSQLRecoveredResult {
	return ClassicSQLRecoveredResult{
		OrderID:               result.OrderID,
		AccountID:             result.AccountID,
		ProvisionerID:         result.ProvisionerID,
		CSR:                   result.CSR,
		CSRHash:               result.CSRHash,
		IssuerFingerprint:     result.IssuerFingerprint,
		Serial:                result.Serial,
		IntentDigest:          result.IntentDigest,
		ChainDER:              result.ChainDER,
		CertificateDataJSON:   result.CertificateDataJSON,
		CompletedBeforeExpiry: result.CompletedBeforeExpiry,
	}
}
