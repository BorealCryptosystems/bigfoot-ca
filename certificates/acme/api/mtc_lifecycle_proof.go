// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"

	bigfootjose "github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// verifyMTCLifecycleProof checks the old-key JWS after the previous MTC
// certificate has been validated against configured trust and revocation.
// It grants no ACME authorization and does not consume the proof identifier.
func verifyMTCLifecycleProof(request mtcLifecycleRequest, csrDER []byte,
	previous *x509.Certificate, caIdentity, provisionerID, accountID,
	orderID string, now time.Time, maxTokenBytes, maxHeaderBytes int64,
	maxLifetime, clockSkew time.Duration,
) (string, time.Time, error) {
	if request.Version != 1 || previous == nil ||
		!bytes.Equal(previous.Raw, request.PreviousCertificate) ||
		len(csrDER) == 0 || caIdentity == "" || provisionerID == "" ||
		accountID == "" || orderID == "" || now.IsZero() {
		return "", time.Time{}, errors.New("invalid MTC lifecycle proof context")
	}
	canonical, err := mtcLifecycleCanonicalRequest(csrDER, request)
	if err != nil {
		return "", time.Time{}, err
	}
	payload, err := bigfootjose.VerifySLHProofV1(request.Proof,
		request.PreviousCertificate, previous.PublicKey,
		maxTokenBytes, maxHeaderBytes)
	if err != nil {
		return "", time.Time{}, err
	}
	claims, err := bigfootjose.ParseSLHProofV1Claims(payload)
	if err != nil {
		return "", time.Time{}, err
	}
	subject, err := bigfootjose.SLHProofV1Subject(request.PreviousCertificate)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := claims.CheckIdentityAndTime(provisionerID, subject,
		caIdentity, now, maxLifetime, clockSkew); err != nil {
		return "", time.Time{}, err
	}
	if err := claims.CheckRequest(canonical, request.Operation, "POST",
		"acme/finalize-mtc/v1", map[string]string{
			"accountID": accountID,
			"orderID":   orderID,
		}); err != nil {
		return "", time.Time{}, err
	}
	return claims.ID, time.Unix(claims.Expiry, 0).Add(clockSkew), nil
}
