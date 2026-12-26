// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"net"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/webhook"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func popOrderNotReady() *Error {
	return NewError(ErrorOrderNotReadyType, "KEM PoP order is not ready")
}

// FinalizePoP uses the authorized newOrder identifiers and exact PoP SPKI.
// A PoP order uses an empty JSON object instead of a CSR.
func (o *Order) FinalizePoP(ctx context.Context, db DB,
	auth KEMCertificateAuthority, p Provisioner,
) error {
	if err := o.checkPoPIssuer(auth); err != nil {
		return err
	}
	if o == nil || o.PoP == nil || !o.PoP.Valid() ||
		db == nil || auth == nil || p == nil ||
		o.PoP.ProvisionerName != p.GetName() {
		return NewError(ErrorMalformedType, "invalid ML-KEM PoP order")
	}
	store, ok := db.(PoPOrderStore)
	if !ok {
		return NewError(ErrorNotImplementedType, "ACME PoP storage is unavailable")
	}
	if err := o.UpdateStatus(ctx, db); err != nil {
		return err
	}
	if o.Assignment != nil && o.Status == StatusProcessing {
		if err := o.reconcileBoundPoP(ctx, db, auth, p); err != nil {
			return err
		}
	}
	if o.Status == StatusValid {
		return nil
	}
	if o.Status != StatusReady {
		return popOrderNotReady()
	}
	now, err := acmeDecisionNow(ctx, db)
	if err != nil {
		return WrapErrorISE(err, "error reading ACME decision clock")
	}
	if !now.Before(o.ExpiresAt) {
		return popOrderNotReady()
	}
	subject, err := mlkem.ParseSPKI(o.PoP.SubjectSPKI)
	if err != nil || subject.Profile() != o.PoP.Profile {
		return NewErrorISE("ML-KEM PoP order key is invalid")
	}
	templateData := x509util.NewTemplateData()
	sans := make([]x509util.SubjectAlternativeName, 0,
		len(o.Identifiers)-1)
	certificate := &x509.Certificate{
		PublicKey:               subject,
		PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
		RawSubjectPublicKeyInfo: append([]byte(nil), o.PoP.SubjectSPKI...),
		NotBefore:               o.NotBefore,
		NotAfter:                o.NotAfter,
		KeyUsage:                x509.KeyUsageKeyEncipherment,
	}
	for _, identifier := range o.Identifiers {
		switch identifier.Type {
		case PoP:
			if identifier.Value != "" {
				return NewErrorISE("PoP identifier has a value")
			}
		case DNS:
			certificate.DNSNames = append(certificate.DNSNames,
				identifier.Value)
			sans = append(sans, x509util.SubjectAlternativeName{
				Type: x509util.DNSType, Value: identifier.Value,
			})
			if certificate.Subject.CommonName == "" &&
				len(identifier.Value) <= 64 {
				certificate.Subject = pkix.Name{CommonName: identifier.Value}
			}
		case IP:
			ip := net.ParseIP(identifier.Value)
			if ip == nil {
				return NewErrorISE("PoP order IP identifier is invalid")
			}
			certificate.IPAddresses = append(certificate.IPAddresses, ip)
			sans = append(sans, x509util.SubjectAlternativeName{
				Type: x509util.IPType, Value: ip.String(),
			})
		default:
			return NewErrorISE("unsupported PoP order identifier")
		}
	}
	if len(sans) == 0 {
		return NewErrorISE("PoP order has no certificate identifier")
	}
	templateData.SetCommonName(certificate.Subject.CommonName)
	templateData.SetSubjectAlternativeNames(sans...)
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
	signOptions, err := p.AuthorizeSign(ctx, "")
	if err != nil {
		return WrapErrorISE(err, "error retrieving ACME authorization options")
	}
	for _, option := range signOptions {
		if controller, ok := option.(*provisioner.WebhookController); ok {
			controller.TemplateData = templateData
		}
	}
	templateOption, err := provisioner.CustomTemplateOptions(p.GetOptions(),
		templateData, x509util.DefaultKEMLeafTemplate)
	if err != nil {
		return WrapErrorISE(err, "error preparing ML-KEM certificate template")
	}
	signOptions = append(signOptions, templateOption)
	if err := checkOrderCAA(ctx, o.Identifiers, p); err != nil {
		return err
	}
	options := provisioner.SignOptions{
		NotBefore: provisioner.NewTimeDuration(o.NotBefore),
		NotAfter:  provisioner.NewTimeDuration(o.NotAfter),
	}
	if o.Replaces != "" {
		if _, _, err := o.verifyFinalMandate(ctx, db, p, nil); err != nil {
			return err
		}
	}
	finalizerToken, err := store.BeginPoPFinalizer(ctx, o.ID)
	if err != nil {
		return err
	}
	defer store.EndPoPFinalizer(o.ID, finalizerToken)
	reservedOrder := false
	reservationAttempted := false
	claimConfirmed := false
	stageAttempted := false
	abortReserved := func(original error) error {
		if !reservedOrder || claimConfirmed || stageAttempted {
			return original
		}
		if abortErr := store.AbortPoPOrder(context.WithoutCancel(ctx), o.AccountID,
			o.ProvisionerID, o.ID, finalizerToken); abortErr != nil {
			return NewErrorISE("ML-KEM order abort failed after issuance error: %v; original: %v",
				abortErr, original)
		}
		return original
	}
	reserve := func(ctx context.Context) error {
		reservationAttempted = true
		reserved, err := store.ReservePoPOrder(ctx, o.AccountID,
			o.ProvisionerID, o.ID, finalizerToken)
		if err != nil {
			return err
		}
		reservedOrder = true
		if reserved.PoP == nil ||
			!bytes.Equal(reserved.PoP.SubjectSPKI,
				o.PoP.SubjectSPKI) ||
			reserved.PoP.Profile != o.PoP.Profile {
			return NewErrorISE("reserved PoP subject key changed")
		}
		// The authority invokes the signer immediately after this callback.
		// A separate durable claim rechecks the account after reservation.
		if err := store.ClaimPoPSigning(ctx, o.AccountID,
			o.ProvisionerID, o.ID, finalizerToken); err != nil {
			return err
		}
		claimConfirmed = true
		return nil
	}
	beforeStore := func(ctx context.Context, chain []*x509.Certificate) error {
		stageAttempted = true
		return store.StageSignedPoPOrder(ctx, o.AccountID,
			o.ProvisionerID, o.ID, finalizerToken, chain)
	}
	chain, err := o.signPoP(ctx, db, auth, p, subject, certificate,
		options, reserve, beforeStore, signOptions...)
	if err != nil {
		if errors.Is(err, ErrPoPResultLate) {
			return WrapError(ErrorOrderNotReadyType, err, "PoP result cannot be published after its deadline")
		}
		var refused *errs.Error
		denied := errors.Is(err, registry.ErrConflict) || errors.As(err, &refused) && refused.StatusCode() == http.StatusForbidden
		if o.Assignment != nil && !reservationAttempted && denied {
			return WrapError(ErrorUnauthorizedType, err, "issuer policy refused PoP finalization")
		}
		if webhookErr, ok := err.(*webhook.Error); ok {
			return NewDetailedError(ErrorUnauthorizedType,
				"%s", webhookErr.Error())
		}
		return abortReserved(err)
	}
	if len(chain) < 2 || chain[0] == nil ||
		chain[0].KeyUsage != x509.KeyUsageKeyEncipherment ||
		!bytes.Equal(chain[0].RawSubjectPublicKeyInfo,
			o.PoP.SubjectSPKI) {
		return abortReserved(NewErrorISE(
			"signed KEM certificate does not match the expected key and usage"))
	}
	if err := store.StageStoredPoPOrder(context.WithoutCancel(ctx),
		o.AccountID, o.ProvisionerID, o.ID, finalizerToken, chain); err != nil {
		return err
	}
	stored := &Certificate{
		AccountID:     o.AccountID,
		OrderID:       o.ID,
		Leaf:          chain[0],
		Intermediates: chain[1:],
	}
	// A request cancellation after signature cannot undo the certificate.
	// Publish the certificate and order with a context independent of the client.
	completed, err := store.PublishPoPCertificate(context.WithoutCancel(ctx),
		o.AccountID, o.ProvisionerID, o.ID, finalizerToken, stored)
	if err != nil {
		return err
	}
	*o = *completed
	return nil
}
