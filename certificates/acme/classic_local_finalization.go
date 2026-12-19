// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "errors"

// ErrClassicLocalSigningDenied marks a proven refusal before the one-use
// signing claim. Storage and uncertain COMMIT failures use other errors.
var ErrClassicLocalSigningDenied = errors.New("local signing precondition denied")

// ClassicLocalFinalizationIntent binds the signed request, issuer and serial
// before the local CA can invoke its signer. The embedded store admits one
// writer and reserves the intent atomically with the processing order.
type ClassicLocalFinalizationIntent struct {
	OrderID           string
	AccountID         string
	ProvisionerID     string
	CSR               ClassicSQLCSR
	IssuerFingerprint [32]byte
	Serial            string
}

// ClassicLocalSignedResult is the exact chain and attribution returned by
// that one signing operation. ChainDER is leaf first.
type ClassicLocalSignedResult struct {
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
