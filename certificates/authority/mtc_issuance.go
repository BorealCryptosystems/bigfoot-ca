// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/smallstep/nosql/database"
)

type mtcRequestBinding struct {
	Domain           string
	Origin           string
	Provisioner      string
	PrincipalIssuer  string
	PrincipalSubject string
	IdempotencyKey   [32]byte
	CSR              [32]byte
	Options          [32]byte
}

func (binding mtcRequestBinding) digest() ([32]byte, error) {
	encoded, err := json.Marshal(binding)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// SubmitMTCWithContext authenticates an OTT and applies the ordinary Step-CA
// CSR, provisioner, template, constraint, and webhook checks before adding
// one standalone MTC entry. It does not return or publish a certificate; the
// checkpoint worker and the issuer's Complete operation own that transition.
// The returned request ID is a digest of the CA log, authenticated principal,
// provisioner, caller's idempotency key, CSR, and signing options. A retry
// needs a fresh valid OTT and the same idempotency key. The ID is not an
// authorization credential.
func (a *Authority) SubmitMTCWithContext(ctx context.Context, engine *issuer.Issuer,
	ott string, idempotencyKey [32]byte, csr *x509.CertificateRequest,
	options provisioner.SignOptions,
) ([32]byte, uint64, error) {
	if a == nil || !a.mtcRole || engine == nil || engine.Origin() == "" || ott == "" ||
		idempotencyKey == [32]byte{} ||
		csr == nil || ctx == nil || ctx.Err() != nil ||
		len(csr.Raw) == 0 || len(csr.Raw) > engine.MaxCSRBytes() {
		return [32]byte{}, 0, errs.BadRequest("invalid MTC issuance request")
	}
	if err := csr.CheckSignature(); err != nil {
		return [32]byte{}, 0, errs.BadRequestErr(err, "invalid MTC certificate request")
	}
	optionBytes, err := json.Marshal(options)
	if err != nil {
		return [32]byte{}, 0, errs.BadRequestErr(err, "invalid MTC signing options")
	}
	optionHash := sha256.Sum256(optionBytes)
	csrHash := sha256.Sum256(csr.Raw)
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
	authorized, err := a.Authorize(ctx, ott)
	if err != nil {
		return [32]byte{}, 0, errs.UnauthorizedErr(err)
	}
	tokenProvider, claims, err := a.getProvisionerFromToken(ott)
	if err != nil || tokenProvider == nil || claims == nil ||
		claims.Issuer == "" || claims.Subject == "" {
		return [32]byte{}, 0, errs.Unauthorized("MTC principal is unavailable")
	}
	var requestID [32]byte
	var index uint64
	_, _, err = a.signX509WithIssuer(ctx, csr, options,
		func(leaf *x509.Certificate, provider provisioner.Interface,
			_ *casapi.ProvisionerInfo,
		) ([]*x509.Certificate, error) {
			if provider == nil || provider.GetID() == "" {
				return nil, errs.Forbidden("MTC issuance requires an authorized provisioner")
			}
			if provider.GetID() != tokenProvider.GetID() {
				return nil, errs.Forbidden("MTC provisioner changed during authorization")
			}
			requestID, err = (mtcRequestBinding{
				Domain: "bigfoot-ca/mtc/sign/v1", Origin: engine.Origin(),
				Provisioner:      provider.GetID(),
				PrincipalIssuer:  claims.Issuer,
				PrincipalSubject: claims.Subject,
				IdempotencyKey:   idempotencyKey,
				CSR:              csrHash, Options: optionHash,
			}).digest()
			if err != nil {
				return nil, err
			}
			index, err = engine.Submit(requestID, leaf, csr.RawSubjectPublicKeyInfo)
			return nil, err
		}, authorized...)
	if err != nil {
		return [32]byte{}, 0, err
	}
	return requestID, index, nil
}

// SubmitACMEMTCWithContext appends an ACME order that has already passed
// account, challenge, CSR and provisioner authorization in the ACME layer.
// It reruns the authority's ordinary template, policy and webhook checks on
// every retry. The caller must reserve the order with this request ID before
// calling and mark it processing only after this method succeeds.
func (a *Authority) SubmitACMEMTCWithContext(ctx context.Context,
	engine *issuer.Issuer, requestID [32]byte, provisionerID string,
	csr *x509.CertificateRequest, options provisioner.SignOptions,
	extra ...provisioner.SignOption,
) (uint64, error) {
	if a == nil || engine == nil || engine.Origin() == "" ||
		requestID == [32]byte{} || provisionerID == "" ||
		csr == nil || ctx == nil || ctx.Err() != nil ||
		len(csr.Raw) == 0 || len(csr.Raw) > engine.MaxCSRBytes() {
		return 0, errs.BadRequest("invalid ACME MTC issuance request")
	}
	if err := csr.CheckSignature(); err != nil {
		return 0, errs.BadRequestErr(err, "invalid ACME MTC certificate request")
	}
	var index uint64
	_, _, err := a.signX509WithIssuer(ctx, csr, options,
		func(leaf *x509.Certificate, provider provisioner.Interface,
			_ *casapi.ProvisionerInfo,
		) ([]*x509.Certificate, error) {
			if provider == nil || provider.GetType() != provisioner.TypeACME ||
				provider.GetID() != provisionerID {
				return nil, errs.Forbidden("ACME MTC provisioner changed during authorization")
			}
			var err error
			index, err = engine.Submit(requestID, leaf, csr.RawSubjectPublicKeyInfo)
			return nil, err
		}, extra...)
	if err != nil {
		return 0, err
	}
	return index, nil
}

// CompleteMTCWithContext completes a published issuance and registers its
// exact DER in the ordinary authority certificate store. A caller must first
// authenticate and authorize retrieval of requestID; it is not a credential.
// The certificate is returned only after durable registration succeeds.
func (a *Authority) CompleteMTCWithContext(ctx context.Context,
	engine *issuer.Issuer, requestID [32]byte, now time.Time,
) ([]byte, error) {
	if a == nil || engine == nil || ctx == nil || ctx.Err() != nil ||
		requestID == [32]byte{} || now.IsZero() {
		return nil, errs.BadRequest("invalid MTC completion request")
	}
	if sqlStore, ok := a.db.(*db.DB); ok &&
		sqlStore.SQLSchemaValidationOnly() {
		return nil, errs.Forbidden("MTC SQL completion requires the original provisioner binding")
	}
	der, err := engine.Complete(ctx, requestID, now)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	provider, err := a.LoadProvisionerByCertificate(cert)
	if err != nil || provider == nil {
		return nil, errs.Forbidden("MTC certificate provisioner is unavailable")
	}
	// Unlike the inherited signing path, MTC cannot declare an issuance
	// complete when the AuthDB cannot retain the leaf for revocation.
	_, localStore := a.db.(db.CertificateStorer)
	if !localStore {
		return nil, db.ErrNotImplemented
	}
	prior, err := a.db.GetCertificate(cert.SerialNumber.String())
	if err == nil {
		if prior == nil || !bytes.Equal(prior.Raw, der) {
			return nil, errors.New("MTC serial is registered with different DER")
		}
		return der, nil
	}
	if !database.IsErrNotFound(err) {
		return nil, err
	}
	if store, ok := a.db.(interface {
		StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
	}); ok {
		err = store.StoreCertificateChain(provider, cert)
	} else {
		err = a.db.(db.CertificateStorer).StoreCertificate(cert)
	}
	if err != nil {
		return nil, err
	}
	registered, err := a.db.GetCertificate(cert.SerialNumber.String())
	if err != nil || registered == nil || !bytes.Equal(registered.Raw, der) {
		return nil, errors.New("MTC certificate registration could not be verified")
	}
	return der, nil
}
