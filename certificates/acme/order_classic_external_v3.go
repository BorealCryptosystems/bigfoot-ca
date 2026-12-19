// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

type classicExternalV3Store interface {
	ClassicOrderV3Active() (bool, error)
	ReserveClassicExternalFinalization(context.Context,
		ClassicExternalFinalizationIntent) (*Order, [32]byte, error)
	BeginClassicExternalSigning(context.Context,
		ClassicExternalFinalizationIntent, [32]byte, []byte) error
	AbortClassicExternalBeforeSigning(context.Context, string) (*Order, error)
	RecordClassicExternalSignedResult(context.Context,
		ClassicExternalSignedResult) (ClassicExternalRecoveredResult, error)
	MarkClassicExternalProfileValidated(context.Context, string, [32]byte) error
	PublishClassicExternalSignedResult(context.Context, string) (*Order, error)
}

type classicExternalAuthority interface {
	ExternalSigningConfigured() bool
	PrepareExternalSign() (*authority.PreparedExternalSign, error)
	StoreClassicExternalCertificate(context.Context,
		certdb.ClassicExternalCACertificate) error
}

func newClassicExternalOperationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6],
		raw[6:8], raw[8:10], raw[10:]), nil
}

// finalizeClassicExternalV3 uses one durable claim for the first native CAS
// request. A failed or timed-out call leaves processing for read-only
// reconciliation; no retry may issue a second provider request.
func (o *Order) finalizeClassicExternalV3(ctx context.Context, database DB,
	csr *x509.CertificateRequest, auth CertificateAuthority,
	compositeAuth CompositeCertificateAuthority,
	options provisioner.SignOptions, signOps []provisioner.SignOption,
) (bool, error) {
	store, ok := database.(classicExternalV3Store)
	if !ok {
		return false, nil
	}
	active, err := store.ClassicOrderV3Active()
	if err != nil {
		return true, err
	}
	if !active {
		return false, nil
	}
	signer, ok := auth.(classicExternalAuthority)
	if !ok || !signer.ExternalSigningConfigured() {
		return false, nil
	}
	if compositeAuth != nil {
		return true, NewError(ErrorBadCSRType,
			"native external CAS does not support composite ACME issuance")
	}
	prepared, err := signer.PrepareExternalSign()
	if err != nil {
		return true, err
	}
	operationID, err := newClassicExternalOperationID()
	if err != nil {
		return true, err
	}
	intent := ClassicExternalFinalizationIntent{
		OrderID:       o.ID,
		AccountID:     o.AccountID,
		ProvisionerID: o.ProvisionerID,
		OperationID:   operationID,
		CSRDER:        csr.Raw,
		TrustedRoots:  prepared.TrustedRootsDER(),
	}
	reserved, digest, err := store.ReserveClassicExternalFinalization(ctx,
		intent)
	if err != nil {
		return true, err
	}
	*o = *reserved
	callbacks := authority.ExternalSignCallbacks{
		OperationID: operationID,
		BeforeSign: func(beginContext context.Context,
			approved authority.ExternalApprovedTemplate,
		) error {
			approvedWire, marshalErr := approved.MarshalBinary()
			if marshalErr != nil {
				return marshalErr
			}
			beginErr := store.BeginClassicExternalSigning(beginContext,
				intent, digest, approvedWire)
			if errors.Is(beginErr, ErrClassicExternalSigningDenied) {
				aborted, abortErr := store.AbortClassicExternalBeforeSigning(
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
			approvedTemplate authority.ExternalApprovedTemplate,
		) error {
			result := ClassicExternalSignedResult{
				OrderID:             intent.OrderID,
				AccountID:           intent.AccountID,
				ProvisionerID:       intent.ProvisionerID,
				OperationID:         operationID,
				CSRHash:             sha256.Sum256(intent.CSRDER),
				IntentDigest:        digest,
				ChainDER:            chain,
				CertificateDataJSON: certificateData,
			}
			recovered, err := store.RecordClassicExternalSignedResult(
				resultContext, result)
			if err != nil {
				return err
			}
			issued, err := x509.ParseCertificate(recovered.ChainDER[0])
			if err != nil {
				return NewErrorISE("external certificate is invalid")
			}
			if err := authority.ValidateExternalIssuedTemplate(
				approvedTemplate, issued); err != nil {
				return NewErrorISE("external certificate exceeds approved profile")
			}
			if err := ValidateClassicExternalIssuedOrder(o, recovered); err != nil {
				return NewErrorISE("external certificate differs from ACME order")
			}
			if err := store.MarkClassicExternalProfileValidated(resultContext,
				o.ID, approvedTemplate.Digest()); err != nil {
				return err
			}
			if err := signer.StoreClassicExternalCertificate(resultContext,
				certdb.ClassicExternalCACertificate{
					OrderID:             recovered.OrderID,
					AccountID:           recovered.AccountID,
					ProvisionerID:       recovered.ProvisionerID,
					OperationID:         recovered.OperationID,
					CSRHash:             recovered.CSRHash,
					IntentDigest:        recovered.IntentDigest,
					Serial:              recovered.Serial,
					IssuerFingerprint:   recovered.IssuerFingerprint,
					ChainDER:            recovered.ChainDER,
					CertificateDataJSON: recovered.CertificateDataJSON,
				}); err != nil {
				return err
			}
			completed, err := store.PublishClassicExternalSignedResult(
				resultContext, o.ID)
			if err != nil {
				return err
			}
			*o = *completed
			return nil
		},
	}
	_, err = prepared.SignX509(ctx, csr, options, callbacks, signOps...)
	if err != nil {
		if o.Status == StatusProcessing ||
			errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) {
			return true, NewError(ErrorOrderNotReadyType,
				"external signing outcome requires reconciliation")
		}
		return true, err
	}
	if o.Status != StatusValid || o.CertificateID == "" {
		return true, NewErrorISE("external certificate publication is incomplete")
	}
	return true, nil
}
