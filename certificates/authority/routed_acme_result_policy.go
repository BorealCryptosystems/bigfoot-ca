// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/x509"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Current subject restrictions apply to both recovery paths. Permission for
// creating a new effect is deliberately separate: reading the original chain
// does not issue, renew or rekey. The pinned initial decision remains binding.
func (a *Authority) checkACMEResultPolicy(binding ACMEOrderBinding, leaf, issuer *x509.Certificate, kem bool) error {
	prov, err := a.LoadProvisionerByID(binding.ProvisionerID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrACMEResultWithheld, err)
	}
	p, ok := provisioner.AuthenticatedProvisioner(prov).(*provisioner.ACME)
	if !ok || !a.activeX509Provisioner(p) {
		return fmt.Errorf("%w: active ACME provisioner unavailable", ErrACMEResultWithheld)
	}
	if kem {
		key, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
		if err != nil {
			return err
		}
		if !p.AllowsPoPProfile(string(key.Profile())) {
			return fmt.Errorf("%w: current provisioner refuses KEM profile", ErrACMEResultWithheld)
		}
	} else {
		name, err := provisioner.SignatureSubjectName(leaf.PublicKey)
		if err != nil || issuer == nil {
			return fmt.Errorf("%w: signature subject or issuer unavailable", ErrACMEResultWithheld)
		}
		issuerName, err := provisioner.SignatureSubjectName(issuer.PublicKey)
		if err != nil {
			return fmt.Errorf("%w: issuer signature profile unavailable", ErrACMEResultWithheld)
		}
		switch issuerName {
		case "RSA", "ECDSA", "Ed25519":
			issuerName = "classic"
		}
		if !provisioner.AllowsSignatureSubjectSelection(p, issuerName, name) {
			return fmt.Errorf("%w: current provisioner refuses signature subject profile", ErrACMEResultWithheld)
		}
	}
	if err := p.SignaturePolicy.CheckTemplate(leaf); err != nil {
		return fmt.Errorf("%w: %w", ErrACMEResultWithheld, err)
	}
	return nil
}
