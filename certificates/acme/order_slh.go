// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ErrSLHSigningDenied is returned only when the durable claim proves that
// account, authorization or order eligibility failed before signing.
var ErrSLHSigningDenied = errors.New("SLH signing claim denied")

// FinalizeSLH runs the common ACME authorization and template checks before
// reserving one durable claim for a verified CSR with an SLH key or issuer.
func (o *Order) FinalizeSLH(ctx context.Context, db DB,
	csr *x509.CertificateRequest, request casapi.X509Request,
	auth SLHCertificateAuthority, p Provisioner,
) error {
	if o == nil || db == nil || auth == nil || p == nil || csr == nil ||
		len(request.RawDER()) == 0 {
		return NewError(ErrorBadCSRType, "SLH certificate request is unavailable")
	}
	cfg, ok := p.(*provisioner.ACME)
	if !ok || cfg == nil || cfg.GetID() == "" || o.ProvisionerID != cfg.GetID() ||
		!bytes.Equal(csr.Raw, request.RawDER()) {
		return NewError(ErrorUnauthorizedType, "signed request or provisioner mismatch")
	}
	verified, err := request.SignatureProjection()
	if err != nil {
		return NewError(ErrorBadCSRType, "invalid signed request")
	}
	issuer, slhIssuer := auth.SLHX509Profile()
	subject, err := provisioner.SignatureSubjectName(verified.PublicKey)
	_, slhSubjectErr := request.SLH()
	if err != nil || !slhIssuer && slhSubjectErr != nil ||
		cfg.SignaturePolicy == nil && issuer != subject ||
		!provisioner.AllowsSignatureSubject(cfg, issuer, subject) {
		return NewError(ErrorBadCSRType, "signature subject profile is not authorized")
	}
	return o.finalize(ctx, db, verified, auth, nil, auth, nil, nil, request, p)
}

func (o *Order) finalizeSLHPrepared(ctx context.Context, db DB,
	request casapi.X509Request, auth SLHCertificateAuthority,
	csrHash [32]byte, signOptions provisioner.SignOptions,
	signOps []provisioner.SignOption,
) error {
	store, ok := db.(SLHFinalizationStore)
	if !ok {
		return NewErrorISE("ACME database cannot reserve SLH finalization")
	}
	identity, ok := auth.(interface{ GetDatabase() authoritydb.AuthDB })
	if !ok {
		return NewErrorISE("SLH authority store identity is unavailable")
	}
	shared, ok := db.(interface {
		SharesAuthorityStore(authoritydb.AuthDB) bool
	})
	if !ok || !shared.SharesAuthorityStore(identity.GetDatabase()) {
		return NewErrorISE("SLH ACME and authority stores must be shared")
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 158)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return WrapErrorISE(err, "error generating SLH certificate serial")
	}
	serial.Add(serial, serialLimit)
	intent := SLHFinalizationIntent{
		OrderID:       o.ID,
		AccountID:     o.AccountID,
		ProvisionerID: o.ProvisionerID,
		CSRDER:        request.RawDER(),
		CSRHash:       csrHash,
		Serial:        serial.String(),
		NotBefore:     o.NotBefore.UTC().Truncate(time.Second),
		NotAfter:      o.NotAfter.UTC().Truncate(time.Second),
	}
	reserved, err := store.ReserveSLHFinalization(ctx, intent)
	if err != nil {
		return err
	}
	*o = *reserved
	// The intent survives every error after this point. A retry may inspect the
	// processing order, but cannot acquire a second signing claim.
	signOps = append(signOps, provisioner.CertificateModifierFunc(
		func(cert *x509.Certificate, _ provisioner.SignOptions) error {
			cert.SerialNumber = new(big.Int).Set(serial)
			cert.NotBefore = intent.NotBefore
			cert.NotAfter = intent.NotAfter
			return nil
		},
	))
	claimAuth, ok := auth.(SLHClaimCertificateAuthority)
	if !ok {
		return NewErrorISE("SLH issuer cannot enforce the ACME signing claim")
	}
	var signedCert *Certificate
	_, err = claimAuth.SignSLHWithContextClaim(ctx, request,
		signOptions, func(claimContext context.Context,
			certificateDataJSON []byte,
		) error {
			claimErr := store.BeginSLHSigning(claimContext, intent,
				certificateDataJSON)
			if !errors.Is(claimErr, ErrSLHSigningDenied) {
				return claimErr
			}
			aborted, abortErr := store.AbortSLHBeforeSigning(
				claimContext, intent)
			if abortErr != nil {
				return errors.Join(claimErr, abortErr)
			}
			*o = *aborted
			return claimErr
		}, func(resultContext context.Context,
			chain []casapi.X509Certificate,
		) error {
			cert, certErr := slhCertificateFromChain(o, intent,
				request, chain)
			if certErr != nil {
				return certErr
			}
			if err := store.RecordSLHSignedResult(resultContext,
				intent, cert); err != nil {
				return err
			}
			if err := validateSLHLeafIdentifiers(o, request,
				cert.Leaf); err != nil {
				return err
			}
			signedCert = cert
			return nil
		}, signOps...)
	if err != nil {
		return WrapErrorISE(err, "SLH signing outcome is uncertain for order %s", o.ID)
	}
	if signedCert == nil {
		return NewErrorISE("SLH signing outcome is uncertain for order %s", o.ID)
	}
	completed, err := store.CompleteSLHFinalization(ctx, intent,
		signedCert)
	if err != nil {
		return WrapErrorISE(err, "SLH publication outcome is uncertain for order %s", o.ID)
	}
	*o = *completed
	return nil
}

func slhCertificateFromChain(order *Order,
	intent SLHFinalizationIntent, request casapi.X509Request,
	chain []casapi.X509Certificate,
) (*Certificate, error) {
	if len(chain) == 0 {
		return nil, NewErrorISE("SLH certificate chain is empty")
	}
	certificates := make([]*x509.Certificate, 0, len(chain))
	for _, item := range chain {
		metadata, err := composite.ParseMixedCertificate(item.RawDER(), composite.DERLimits{
			MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
		})
		if err != nil {
			return nil, WrapErrorISE(err, "invalid SLH certificate chain")
		}
		certificates = append(certificates, metadata)
	}
	leaf := certificates[0]
	if leaf == nil || leaf.SerialNumber == nil ||
		leaf.SerialNumber.String() != intent.Serial ||
		!leaf.NotBefore.Equal(intent.NotBefore) ||
		!leaf.NotAfter.Equal(intent.NotAfter) ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo,
			requestSubjectSPKI(request)) {
		return nil, NewErrorISE(
			"signed SLH certificate differs from reserved intent")
	}
	return &Certificate{
		AccountID:     order.AccountID,
		OrderID:       order.ID,
		Leaf:          leaf,
		Intermediates: certificates[1:],
	}, nil
}

func validateSLHLeafIdentifiers(order *Order,
	request casapi.X509Request, leaf *x509.Certificate,
) error {
	csrMetadata, err := request.SignatureProjection()
	if err != nil || csrMetadata == nil ||
		ValidateIssuedOrderIdentifiers(order, leaf, csrMetadata) != nil {
		return NewErrorISE("signed SLH identifiers differ from order")
	}
	return nil
}

func requestSubjectSPKI(request casapi.X509Request) []byte {
	metadata, err := request.SignatureProjection()
	if err != nil || metadata == nil {
		return nil
	}
	return metadata.RawSubjectPublicKeyInfo
}
