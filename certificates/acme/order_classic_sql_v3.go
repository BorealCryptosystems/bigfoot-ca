// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type classicSQLPreauthorizedAuthority interface {
	PreparePreauthorizedSign() (*authority.PreparedPreauthorizedSign, error)
	StoreClassicSQLCertificate(context.Context, certdb.ClassicSQLCACertificate) error
}

func newClassicSQLSerial() (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	serial := new(big.Int).SetBytes(entropy[:])
	serial.SetBit(serial, 128, 1)
	return serial.String(), nil
}

// Both local and SQL reservations move a ready order to processing. Reject
// incompatible requests before that transition so the client can retry.
func classicCSRForReservation(prepared *authority.PreparedPreauthorizedSign,
	csr *x509.CertificateRequest, request casapi.X509Request,
	compositeAuth CompositeCertificateAuthority,
) (ClassicSQLCSR, error) {
	if compositeAuth == nil {
		if err := prepared.ValidateCSRProfile(csr); err != nil {
			var profileErr *capability.Error
			if errors.As(err, &profileErr) && profileErr.Code == capability.InvalidProfileCode {
				return nil, NewDetailedError(ErrorBadCSRType,
					"certificate request does not match the issuer's X.509 profile")
			}
			return nil, err
		}
		return ClassicX509CSR{DER: csr.Raw}, nil
	}
	profileName, enabled := compositeAuth.CompositeX509Profile()
	profile, err := composite.ProfileFromName(profileName)
	subject, subjectErr := request.Composite()
	if !enabled || err != nil || !profile.Available() || subjectErr != nil {
		return nil, NewError(ErrorBadCSRType, "composite request profile is unavailable")
	}
	return ClassicCompositeCSR{
		DER:     request.RawDER(),
		Profile: subject.Profile(),
	}, nil
}

// finalizeClassicSQLV3 owns the full one-use SQL path. A request retry can
// inspect processing state but cannot call the signer again after reservation.
func (o *Order) finalizeClassicSQLV3(ctx context.Context, database DB,
	csr *x509.CertificateRequest, request casapi.X509Request,
	auth CertificateAuthority, compositeAuth CompositeCertificateAuthority,
	options provisioner.SignOptions, signOps []provisioner.SignOption,
) (bool, error) {
	store, ok := database.(ClassicSQLV3FinalizationStore)
	if !ok {
		return false, nil
	}
	active, err := store.ClassicSQLV3Active()
	if err != nil {
		return true, err
	}
	if !active {
		return false, nil
	}
	signer, ok := auth.(classicSQLPreauthorizedAuthority)
	if !ok {
		return true, NewErrorISE("preauthorized SQL authority is unavailable")
	}
	owner, err := store.ClassicSQLRuntimeOwner()
	if err != nil {
		return true, err
	}
	prepared, err := signer.PreparePreauthorizedSign()
	if err != nil {
		return true, err
	}
	signedCSR, err := classicCSRForReservation(prepared, csr, request, compositeAuth)
	if err != nil {
		return true, err
	}
	serial, err := newClassicSQLSerial()
	if err != nil {
		return true, err
	}
	intent := ClassicSQLFinalizationIntent{
		OrderID: o.ID, AccountID: o.AccountID,
		ProvisionerID: o.ProvisionerID, CSR: signedCSR,
		IssuerFingerprint: prepared.IssuerFingerprint(),
		Serial:            serial, Owner: owner,
	}
	reserved, digest, err := store.ReserveClassicSQLFinalizationV2(ctx, intent)
	if err != nil {
		return true, err
	}
	*o = *reserved
	csrHash := sha256.Sum256(signedCSR.RawDER())
	callbacks := authority.PreauthorizedSignCallbacks{
		Serial: serial, CSRHash: csrHash,
		IssuerFingerprint: intent.IssuerFingerprint,
		BeforeSign: func(beginContext context.Context) error {
			beginErr := store.BeginClassicSQLSigning(beginContext, intent, digest)
			if beginErr == nil {
				return nil
			}
			if errors.Is(beginErr, ErrAccountKeyInactive) ||
				errors.Is(beginErr, ErrClassicFinalizationPrecondition) {
				aborted, changed, abortErr := store.AbortClassicSQLBeforeSigning(
					beginContext, intent, digest)
				if abortErr != nil {
					return errors.Join(beginErr, abortErr)
				}
				if changed {
					*o = *aborted
				}
			}
			return beginErr
		},
		AfterSign: func(resultContext context.Context,
			chain [][]byte, certificateData []byte,
		) error {
			recovered := ClassicSQLRecoveredResult{
				OrderID: intent.OrderID, AccountID: intent.AccountID,
				ProvisionerID: intent.ProvisionerID, CSR: intent.CSR,
				CSRHash: csrHash, IssuerFingerprint: intent.IssuerFingerprint,
				Serial: serial, IntentDigest: digest, ChainDER: chain,
				CertificateDataJSON: certificateData,
			}
			result := ClassicSQLSignedResult{
				OrderID: intent.OrderID, AccountID: intent.AccountID,
				ProvisionerID: intent.ProvisionerID, CSRHash: csrHash,
				IssuerFingerprint: intent.IssuerFingerprint,
				Serial:            serial, Owner: owner, IntentDigest: digest,
				ChainDER: chain, CertificateDataJSON: certificateData,
			}
			return persistClassicSignedResult(resultContext, o, signer,
				recovered,
				func(ctx context.Context) error {
					return store.RecordClassicSignedResult(ctx, result)
				},
				func(ctx context.Context) (*Order, error) {
					return store.PublishClassicSQLSignedResult(ctx, o.ID)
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
		return true, NewErrorISE("classic SQL publication is incomplete")
	}
	return true, nil
}
