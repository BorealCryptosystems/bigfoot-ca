// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// finalizeClassicLocalV3 uses the same prepared native issuer and result
// publication order as SQL, with embedded-store transactions and no SQL owner.
func (o *Order) finalizeClassicLocalV3(ctx context.Context, database DB,
	csr *x509.CertificateRequest, request casapi.X509Request,
	auth CertificateAuthority, compositeAuth CompositeCertificateAuthority,
	options provisioner.SignOptions, signOps []provisioner.SignOption,
) (bool, error) {
	store, ok := database.(ClassicLocalV3FinalizationStore)
	if !ok {
		return false, nil
	}
	active, err := store.ClassicLocalV3Active()
	if err != nil {
		return true, err
	}
	if !active {
		return false, nil
	}
	signer, ok := auth.(classicSQLPreauthorizedAuthority)
	if !ok {
		return true, NewErrorISE("preauthorized local authority is unavailable")
	}
	prepared, err := signer.PreparePreauthorizedSign()
	if err != nil {
		return true, err
	}
	serial, err := newClassicSQLSerial()
	if err != nil {
		return true, err
	}
	var signedCSR ClassicSQLCSR
	if compositeAuth == nil {
		signedCSR = ClassicX509CSR{DER: csr.Raw}
	} else {
		profileName, enabled := compositeAuth.CompositeX509Profile()
		profile, profileErr := composite.ProfileFromName(profileName)
		if !enabled || profileErr != nil || len(request.RawDER()) == 0 {
			return true, NewError(ErrorBadCSRType,
				"composite request profile is unavailable")
		}
		signedCSR = ClassicCompositeCSR{
			DER: request.RawDER(), Profile: profile,
		}
	}
	intent := ClassicLocalFinalizationIntent{
		OrderID: o.ID, AccountID: o.AccountID,
		ProvisionerID: o.ProvisionerID, CSR: signedCSR,
		IssuerFingerprint: prepared.IssuerFingerprint(), Serial: serial,
	}
	reserved, digest, err := store.ReserveClassicLocalFinalization(ctx, intent)
	if err != nil {
		return true, err
	}
	*o = *reserved
	csrHash := sha256.Sum256(signedCSR.RawDER())
	callbacks := authority.PreauthorizedSignCallbacks{
		Serial: serial, CSRHash: csrHash,
		IssuerFingerprint: intent.IssuerFingerprint,
		BeforeSign: func(beginContext context.Context) error {
			beginErr := store.BeginClassicLocalSigning(beginContext, intent, digest)
			if beginErr == nil {
				return nil
			}
			if errors.Is(beginErr, ErrClassicLocalSigningDenied) {
				aborted, abortErr := store.AbortClassicLocalBeforeSigning(
					beginContext, o.ID)
				if abortErr != nil {
					return errors.Join(beginErr, abortErr)
				}
				*o = *aborted
			}
			return beginErr
		},
		AfterSign: func(resultContext context.Context,
			chain [][]byte, certificateData []byte,
		) error {
			recovered := ClassicLocalRecoveredResult{
				OrderID: intent.OrderID, AccountID: intent.AccountID,
				ProvisionerID: intent.ProvisionerID, CSR: intent.CSR,
				CSRHash: csrHash, IssuerFingerprint: intent.IssuerFingerprint,
				Serial: serial, IntentDigest: digest, ChainDER: chain,
				CertificateDataJSON: certificateData,
			}
			result := ClassicLocalSignedResult{
				OrderID: intent.OrderID, AccountID: intent.AccountID,
				ProvisionerID: intent.ProvisionerID, CSRHash: csrHash,
				IssuerFingerprint: intent.IssuerFingerprint,
				Serial:            serial, IntentDigest: digest, ChainDER: chain,
				CertificateDataJSON: certificateData,
			}
			return persistClassicSignedResult(resultContext, o, signer,
				ClassicLocalValidationView(recovered),
				func(ctx context.Context) error {
					return store.RecordClassicLocalSignedResult(ctx, result)
				},
				func(ctx context.Context) (*Order, error) {
					return store.PublishClassicLocalSignedResult(ctx, o.ID)
				})
		},
	}
	if compositeAuth == nil {
		_, err = prepared.SignX509(ctx, csr, options, callbacks, signOps...)
	} else {
		_, err = prepared.SignComposite(ctx, request, options, callbacks,
			signOps...)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) {
			return true, NewError(ErrorOrderNotReadyType,
				"classic signing outcome requires reconciliation")
		}
		return true, err
	}
	if o.Status != StatusValid || o.CertificateID == "" {
		return true, NewErrorISE("classic local publication is incomplete")
	}
	return true, nil
}
