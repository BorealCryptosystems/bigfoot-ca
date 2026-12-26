// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

func (a *Authority) bindKEMDecision(p *provisioner.ACME, leaf *x509.Certificate, spki []byte) (apiv1.KEMIssuanceDecision, error) {
	var d apiv1.KEMIssuanceDecision
	_, svc := a.kemRecoveryBackend()
	if svc == nil {
		return d, errors.New("unable to pin KEM authority")
	}
	chain, err := svc.KEMIssuerChain()
	if err != nil {
		return d, err
	}
	root, err := composite.VerifyKEMIssuerChain(chain, a.GetRootCertificates(), time.Now())
	if err != nil {
		return d, err
	}
	issuer, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return d, err
	}
	if leaf.SerialNumber == nil {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
		if err != nil {
			return d, err
		}
		leaf.SerialNumber = n
	}
	if leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 159 || serialpolicy.ReservedClassicSQL(leaf.SerialNumber) {
		return d, errors.New("invalid KEM issuance serial")
	}
	if err := a.pinKEMAdministration(p, &d); err != nil {
		return d, err
	}
	d.Serial = leaf.SerialNumber.String()
	d.IssuerFingerprint = sha256.Sum256(chain[0])
	path := make([][32]byte, len(chain))
	for i, der := range chain {
		path[i] = sha256.Sum256(der)
	}
	// Hash the resolved public policy and exact path, never the provisioner
	// object itself, which may carry credentials for other services.
	binding := struct {
		Domain, Authority, Provisioner, IssuerProfile, Serial, Revision, AdminScope string
		IssuerSPKI, Root, Subject                                                   [32]byte
		Path                                                                        [][32]byte
		Enrollment                                                                  *provisioner.KEMEnrollment
		Policy                                                                      *provisioner.KEMPolicy
		Restrictions                                                                *provisioner.SignaturePolicy `json:",omitempty"`

		Names               []string
		Addresses           []string
		NotBefore, NotAfter time.Time
	}{
		Domain: "bigfoot/x509/acme-pop-01/v1", Authority: a.GetID(), Provisioner: p.GetID(),
		IssuerProfile: a.config.AuthorityConfig.X509Profile, Serial: d.Serial, Revision: d.AdminRevision, AdminScope: d.AdminAuthorityID,
		IssuerSPKI: sha256.Sum256(issuer.RawSubjectPublicKeyInfo), Root: sha256.Sum256(root), Subject: sha256.Sum256(spki),
		Path: path, Enrollment: p.KEMEnrollment, Policy: p.KEMPolicy, Names: leaf.DNSNames, Restrictions: p.SignaturePolicy,
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
	}
	for _, ip := range leaf.IPAddresses {
		binding.Addresses = append(binding.Addresses, ip.String())
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return d, err
	}
	d.DecisionHash = sha256.Sum256(raw)
	return d, nil
}

// pinKEMAdministration retains the exact administrative revision without
// copying a provisioner record, which may contain credentials.
func (a *Authority) pinKEMAdministration(p *provisioner.ACME, d *apiv1.KEMIssuanceDecision) error {
	if p.KEMRevision != "" {
		store, ok := a.adminDB.(interface{ AuthorityID() string })
		if !ok || store.AuthorityID() == "" {
			return errors.New("missing KEM administrative scope")
		}
		d.AdminAuthorityID = store.AuthorityID()
		d.AdminRevision = p.KEMRevision
	}
	return nil
}
