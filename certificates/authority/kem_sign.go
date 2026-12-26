// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/smallstep/nosql"
	"net/http"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// SignKEMWithContext signs an ACME-authorized ML-KEM subject. The caller must
// first reserve the PoP order. The unsigned request below is policy metadata,
// never a substitute for possession proof or a signed CSR.
func (a *Authority) SignKEMWithContext(ctx context.Context,
	subject *mlkem.PublicKey, template *x509.Certificate,
	signOpts provisioner.SignOptions,
	reserve func(context.Context) error,
	beforeStore func(context.Context, []*x509.Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if a.mtcRole {
		return nil, errs.Forbidden("ML-KEM issuance is unavailable in an MTC authority")
	}
	chain, prov, err := a.signKEM(ctx, subject, template, signOpts,
		reserve, beforeStore, extraOpts...)
	if a != nil && a.meter != nil {
		a.meter.X509Signed(chain, prov, err)
	}
	return chain, err
}

func (a *Authority) signKEM(ctx context.Context,
	subject *mlkem.PublicKey, template *x509.Certificate,
	signOpts provisioner.SignOptions,
	reserve func(context.Context) error,
	beforeStore func(context.Context, []*x509.Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil ||
		ctx == nil || ctx.Err() != nil || subject == nil || template == nil ||
		reserve == nil || beforeStore == nil ||
		a.x509CAService == nil {
		return nil, nil, errs.BadRequest("invalid ML-KEM signing context")
	}
	if a.retiredIssuer != nil {
		return nil, nil, errs.Forbidden("issuer retired")
	}
	if !a.KEMPoPRecoveryAvailable() {
		return nil, nil, errs.InternalServer(
			"ML-KEM PoP requires recoverable local authority storage")
	}

	service, ok := a.x509CAService.(casapi.KEMCertificateAuthorityService)
	if !ok {
		return nil, nil, errs.InternalServer("ML-KEM certificate issuer is unavailable")
	}
	return a.renderKEM(ctx, subject, template, signOpts, nil,
		func(leaf *x509.Certificate, selected *provisioner.ACME, pInfo *casapi.ProvisionerInfo, signOpts provisioner.SignOptions) ([]*x509.Certificate, error) {
			spki, err := mlkem.MarshalSPKI(subject)
			if err != nil {
				return nil, err
			}
			distributionPoint := ""
			if a.config.CRL.IsEnabled() {
				distributionPoint = a.config.CRL.IDPurl
				if distributionPoint == "" {
					distributionPoint = a.config.Audience("/1.0/crl")[0]
				}
			}
			decision, err := a.bindKEMDecision(selected, leaf, spki)
			if err != nil {
				return nil, errs.ForbiddenErr(err, "cannot bind KEM issuance")
			}
			if err := reserve(casapi.WithKEMIssuanceDecision(ctx, decision)); err != nil {
				return nil, errs.ForbiddenErr(err,
					"ML-KEM PoP order reservation failed")
			}
			lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(signOpts.Backdate))
			response, err := service.CreateKEMCertificate(
				&casapi.CreateKEMCertificateRequest{
					Template: leaf, Subject: subject, Decision: &decision,
					Lifetime: lifetime, Backdate: signOpts.Backdate,
					Provisioner: pInfo,
					Limits: composite.DERLimits{
						MaxBytes: composite.MaxTransportChainDERBytes,
						MaxDepth: 32, MaxElements: 10000,
					},
				})
			if err != nil {
				return nil, errs.Wrap(http.StatusInternalServerError,
					err, "error signing ML-KEM certificate")
			}
			if response == nil || len(response.Certificate.RawDER()) == 0 ||
				len(response.CertificateChain) == 0 {
				return nil, errs.InternalServer("ML-KEM CA response is incomplete")
			}
			issuedDER := response.Certificate.RawDER()
			issued, err := x509.ParseCertificate(issuedDER)
			if err != nil || issued.IsCA || issued.SerialNumber == nil || issued.SerialNumber.String() != decision.Serial ||
				!bytes.Equal(issued.RawSubjectPublicKeyInfo, spki) ||
				issued.KeyUsage != x509.KeyUsageKeyEncipherment ||
				distributionPoint != "" && !slices.Contains(issued.CRLDistributionPoints, distributionPoint) {
				return nil, errs.InternalServer("signed ML-KEM certificate is invalid")
			}
			if err := selected.SignaturePolicy.CheckTemplate(issued); err != nil {
				return nil, errs.InternalServer("signed KEM certificate violates usage policy")
			}
			if err := validateKEMOrderIdentity(template, issued); err != nil {
				return nil, errs.InternalServerErr(err,
					errs.WithMessage("signed ML-KEM certificate changed authorized identity"))
			}
			chain := []*x509.Certificate{issued}
			for _, item := range response.CertificateChain {
				certificate, err := x509.ParseCertificate(item.RawDER())
				if err != nil {
					return nil, errs.InternalServerErr(err,
						errs.WithMessage("invalid ML-KEM issuer chain"))
				}
				chain = append(chain, certificate)
			}
			if err := composite.VerifyKEMChain(chain, a.GetRootCertificates(), time.Now()); err != nil {
				return nil, errs.InternalServerErr(err,
					errs.WithMessage("ML-KEM issuer signature is invalid"))
			}
			if err := beforeStore(context.WithoutCancel(ctx), chain); err != nil {
				return nil, errs.Wrap(http.StatusInternalServerError,
					err, "error recording signed ML-KEM certificate")
			}
			if err := a.storeKEMChain(selected, chain); err != nil {
				return nil, err
			}
			return chain, nil

		}, extraOpts...)
}

// storeKEMChain persists and reads back the exact leaf and provisioner.
// Callers must have validated and durably journaled the signed chain first.
func (a *Authority) storeKEMChain(selected *provisioner.ACME, chain []*x509.Certificate) error {
	if len(chain) < 2 || chain[0] == nil || selected == nil {
		return errs.InternalServer("ML-KEM chain is absent")
	}
	prov := wrapProvisioner(selected, nil)
	issued := chain[0]
	store, _ := a.kemRecoveryBackend()
	if store == nil || len(chain) < 2 || issued == nil || issued.SerialNumber == nil {
		return errs.InternalServer("ML-KEM local authority store is unavailable")
	}
	existing, err := store.GetCertificate(issued.SerialNumber.String())
	if err == nil {
		if existing == nil || !bytes.Equal(existing.Raw, issued.Raw) {
			return errs.InternalServer("ML-KEM serial is already assigned")
		}
	} else if nosql.IsErrNotFound(err) {
		if err := a.storeCertificate(prov, chain); err != nil {
			return errs.Wrap(http.StatusInternalServerError, err, "error storing ML-KEM certificate")
		}
	} else {
		return errs.Wrap(http.StatusInternalServerError, err, "ML-KEM authority certificate lookup failed")
	}
	serial := issued.SerialNumber.String()
	confirmed, err := store.GetCertificate(serial)
	if err != nil || confirmed == nil ||
		!bytes.Equal(confirmed.Raw, issued.Raw) {
		return errors.Join(err, errs.InternalServer("ML-KEM authority certificate read-back failed"))
	}
	data, err := store.GetCertificateData(serial)
	if err != nil {
		return errs.Wrap(http.StatusInternalServerError, err, "ML-KEM authority provenance read-back failed")
	}
	encoded, err := json.Marshal(data)
	expected, expectedErr := preauthorizedCertificateData(prov)
	if err != nil || expectedErr != nil || !bytes.Equal(encoded, expected) {
		return errors.Join(err, expectedErr, errs.InternalServer("ML-KEM authority provenance read-back differs"))
	}
	return nil
}
