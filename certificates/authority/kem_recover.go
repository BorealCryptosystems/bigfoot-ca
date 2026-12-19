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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

// KEMPoPRecoveryAvailable reports whether the authority uses the qualified
// local certificate store. An external admin store has different read-back
// semantics and cannot be treated as an equivalent PoP recovery backend.
func (a *Authority) KEMPoPRecoveryAvailable() bool {
	if a == nil {
		return false
	}
	store, ok := a.db.(*db.DB)
	if !ok || store == nil {
		return false
	}
	service, ok := a.x509CAService.(*softcas.SoftCAS)
	if !ok || service == nil {
		return false
	}
	if _, ok := a.adminDB.(interface {
		StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
	}); ok {
		return false
	}
	if _, ok := a.adminDB.(interface {
		StoreCertificateChain(...*x509.Certificate) error
	}); ok {
		return false
	}
	return true
}

// ConfirmKEMPoPStored never signs again. It compares the exact traced leaf
// against the local authority store and writes only that same DER if absent.
// A read-back failure or conflicting serial leaves PoP recovery unresolved.
func (a *Authority) ConfirmKEMPoPStored(ctx context.Context,
	provisionerID string, chain []*x509.Certificate,
) error {
	if ctx == nil || ctx.Err() != nil || provisionerID == "" ||
		len(chain) < 2 || chain[0] == nil ||
		chain[0].SerialNumber == nil || !a.KEMPoPRecoveryAvailable() {
		return errors.New("ML-KEM PoP authority recovery is unavailable")
	}
	p, err := a.LoadProvisionerByID(provisionerID)
	if err != nil || p == nil || p.GetID() != provisionerID {
		return errors.New("ML-KEM PoP provisioner is no longer available")
	}
	roots := x509.NewCertPool()
	for _, root := range a.GetRootCertificates() {
		if root != nil {
			roots.AddCert(root)
		}
	}
	intermediates := x509.NewCertPool()
	for _, issuer := range chain[1:] {
		if issuer == nil {
			return errors.New("ML-KEM PoP recovery chain is incomplete")
		}
		intermediates.AddCert(issuer)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: time.Now(),
	}); err != nil {
		return errors.New("ML-KEM PoP recovery chain is not trusted")
	}
	store, ok := a.db.(*db.DB)
	if !ok || store == nil || !a.KEMPoPRecoveryAvailable() {
		return errors.New("ML-KEM PoP local authority store changed")
	}
	serial := chain[0].SerialNumber.String()
	existing, err := store.GetCertificate(serial)
	if err == nil {
		if !bytes.Equal(existing.Raw, chain[0].Raw) {
			return errors.New("ML-KEM PoP serial belongs to another certificate")
		}
	} else if nosql.IsErrNotFound(err) {
		if err := store.StoreCertificateChain(p, chain...); err != nil {
			return err
		}
	} else {
		return err
	}
	confirmed, err := store.GetCertificate(serial)
	if err != nil || confirmed == nil ||
		!bytes.Equal(confirmed.Raw, chain[0].Raw) {
		return errors.New("ML-KEM PoP authority certificate read-back failed")
	}
	data, err := store.GetCertificateData(serial)
	if err != nil || data == nil || data.Provisioner == nil ||
		data.Provisioner.ID != provisionerID {
		return errors.New("ML-KEM PoP authority provenance read-back failed")
	}
	return nil
}
