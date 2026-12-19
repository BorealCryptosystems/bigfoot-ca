// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/smallstep/nosql/database"
)

// RegisterVerifiedStoredMTC records an already completed embedded-journal
// certificate after checking its exact issuance proof and ACME provisioner.
// It never asks the issuer to create a new certificate or signature.
func (a *Authority) RegisterVerifiedStoredMTC(ctx context.Context,
	engine *issuer.Issuer, requestID [32]byte, provisionerID string,
	now time.Time,
) ([]byte, bool, error) {
	if a == nil || a.db == nil || engine == nil || ctx == nil ||
		ctx.Err() != nil || requestID == [32]byte{} ||
		provisionerID == "" || now.IsZero() {
		return nil, false, errors.New("historical MTC registration is unavailable")
	}
	if sqlStore, ok := a.db.(*db.DB); ok && sqlStore.SQLSchemaValidationOnly() {
		return nil, false, errors.New("embedded MTC registration requires local storage")
	}
	der, found, err := engine.VerifiedStoredACMECertificate(ctx,
		requestID, now)
	if err != nil || !found {
		return nil, found, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert == nil || cert.SerialNumber == nil {
		return nil, false, errors.New("historical MTC certificate is malformed")
	}
	provider, err := a.LoadProvisionerByCertificate(cert)
	if err != nil || provider == nil ||
		provider.GetType() != provisioner.TypeACME ||
		provider.GetID() != provisionerID {
		return nil, false, errors.New("historical MTC provisioner differs")
	}
	if err := a.registerMTCEmbeddedCertificate(provider, cert, der); err != nil {
		return nil, false, err
	}
	return der, true, nil
}

func (a *Authority) registerMTCEmbeddedCertificate(
	provider provisioner.Interface, cert *x509.Certificate, der []byte,
) error {
	if a == nil || a.db == nil || provider == nil || cert == nil ||
		cert.SerialNumber == nil || len(der) == 0 ||
		!bytes.Equal(cert.Raw, der) {
		return errors.New("invalid MTC certificate registration")
	}
	store, ok := a.db.(db.CertificateStorer)
	if !ok {
		return db.ErrNotImplemented
	}
	prior, err := a.db.GetCertificate(cert.SerialNumber.String())
	if err == nil {
		if prior == nil || !bytes.Equal(prior.Raw, der) {
			return errors.New("MTC serial is registered with different DER")
		}
		return nil
	}
	if !database.IsErrNotFound(err) {
		return err
	}
	if chainStore, ok := a.db.(interface {
		StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
	}); ok {
		err = chainStore.StoreCertificateChain(provider, cert)
	} else {
		err = store.StoreCertificate(cert)
	}
	if err != nil {
		return err
	}
	registered, err := a.db.GetCertificate(cert.SerialNumber.String())
	if err != nil || registered == nil || !bytes.Equal(registered.Raw, der) {
		return errors.New("MTC certificate registration could not be verified")
	}
	return nil
}
