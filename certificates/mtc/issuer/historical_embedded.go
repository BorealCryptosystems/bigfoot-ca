// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// VerifiedStoredACMECertificate verifies a certificate already completed in
// an embedded journal. It creates no signing or persistence effect and does
// not decide the certificate's current validity or revocation status.
func (issuer *Issuer) VerifiedStoredACMECertificate(ctx context.Context,
	requestID [32]byte, now time.Time,
) ([]byte, bool, error) {
	if issuer == nil || issuer.effects != nil || ctx == nil ||
		ctx.Err() != nil || requestID == [32]byte{} || now.IsZero() ||
		issuer.trust.Mode != certificate.TrustDirectKey {
		return nil, false, ErrInvalid
	}
	index, tbs, err := issuer.journal.IssuancePayload(requestID)
	if err != nil {
		return nil, false, err
	}
	if len(tbs) == 0 || len(tbs) > issuer.trust.Limits.MaxCertificateBytes {
		return nil, false, ErrInvalid
	}
	storedEntry, err := issuer.journal.Entry(index)
	if err != nil {
		return nil, false, err
	}
	entry, err := certificate.EntryFromTBS(tbs, nil)
	if err != nil || !bytes.Equal(entry, storedEntry) {
		return nil, false, ledger.ErrCorrupt
	}
	der, found, err := issuer.journal.CompletedCertificate(requestID,
		issuer.trust.Limits.MaxCertificateBytes)
	if err != nil || !found {
		return nil, found, err
	}
	if err := issuer.validateHistoricalCompleted(der, tbs, index,
		now); err != nil {
		return nil, false, ErrInvalid
	}
	return der, true, nil
}
