// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// retiredCompositeSigner exposes no general signing operation or KEM
// certificate builder. The private delegate cannot be unwrapped by SoftCAS.
type retiredCompositeSigner struct {
	issuer   []byte
	delegate apiv1.CompositeIssuerSigner
}

func (s *retiredCompositeSigner) Profile() composite.Profile { return s.delegate.Profile() }

func (s *retiredCompositeSigner) CreateCertificateFromIssuer(*x509.Certificate, *composite.Certificate, *composite.PublicKey, composite.DERLimits) ([]byte, error) {
	return nil, errors.New("retired issuer cannot issue certificates")
}

func (s *retiredCompositeSigner) CreateRevocationListFromIssuer(list *x509.RevocationList, issuer *composite.Certificate, limits composite.DERLimits) ([]byte, error) {
	if list == nil || issuer == nil || !bytes.Equal(issuer.RawDER(), s.issuer) {
		return nil, errors.New("retired CRL issuer mismatch")
	}
	return s.delegate.CreateRevocationListFromIssuer(list, issuer, limits)
}

func (a *Authority) restrictIssuer(chain []apiv1.X509Certificate, signer apiv1.CompositeIssuerSigner) (apiv1.CompositeIssuerSigner, error) {
	cert, err := x509.ParseCertificate(chain[0].RawDER())
	if err != nil {
		return nil, err
	}
	pin := a.config.AuthorityConfig.RevocationOnlyIssuerSHA256
	id := sha256.Sum256(cert.Raw)
	if pin != "" && hex.EncodeToString(id[:]) != pin {
		return nil, errors.New("retirement requires the exact issuer certificate")
	}
	store, ok := a.db.(*db.DB)
	if ok {
		if pin != "" {
			if err := a.verifyRetiringCRL(store, cert); err != nil {
				return nil, err
			}
		}
		if err := store.CheckIssuerRetirement(cert.Raw, cert.RawSubjectPublicKeyInfo, pin != ""); err != nil {
			return nil, err
		}
	}
	if pin == "" {
		return signer, nil
	}
	if !ok {
		return nil, errors.New("retirement requires a persistent revocation database")
	}
	a.retiredIssuer = cert
	return &retiredCompositeSigner{issuer: bytes.Clone(cert.Raw), delegate: signer}, nil
}

// Refuse an empty, unrelated or rolled-back distribution scope before
// committing the retirement marker. An expired authentic CRL can be renewed.
func (a *Authority) verifyRetiringCRL(store *db.DB, issuer *x509.Certificate) error {
	const invalid = "retirement requires the existing issuer CRL and distribution point"
	prior, err := store.GetCRL()
	if err != nil || prior == nil || prior.Number < 0 || !a.config.CRL.IsEnabled() {
		return errors.New(invalid)
	}
	parent, err := composite.ParseCertificate(issuer.Raw, issuerDERLimits)
	if err != nil || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New(invalid)
	}
	limits := issuerDERLimits
	limits.MaxBytes = composite.MaxCompositeCRLDERBytes
	list, err := composite.ParseRevocationList(prior.DER, limits)
	if err != nil || list.VerifySignature(parent.SubjectPublicKey()) != nil {
		return errors.New(invalid)
	}
	meta, err := list.Metadata()
	if err != nil || meta.Number == nil || !meta.Number.IsInt64() ||
		meta.Number.Int64() != prior.Number || !bytes.Equal(meta.RawIssuer, issuer.RawSubject) ||
		!bytes.Equal(meta.AuthorityKeyId, issuer.SubjectKeyId) {
		return errors.New(invalid)
	}
	// A prior publication is a lower bound. A durable revocation can be
	// newer than the CRL, for example after interruption of publication.
	if err := store.CheckPublishedRevocations(meta.RevokedCertificateEntries); err != nil {
		return err
	}
	point := a.config.CRL.IDPurl
	if point == "" {
		point = a.config.Audience("/1.0/crl")[0]
	}
	expected, err := marshalDistributionPoint(point)
	if err == nil {
		for _, ext := range meta.Extensions {
			if ext.Id.Equal(oidExtensionIssuingDistributionPoint) && ext.Critical && bytes.Equal(ext.Value, expected) {
				return nil
			}
		}
	}
	return errors.New(invalid)
}

// The startup publication also covers a revocation committed just before
// shutdown. Require the complete snapshot before replacing the cached CRL.
func retiredCRLMatches(der []byte, issuer *x509.Certificate, expected *x509.RevocationList) bool {
	if issuer == nil || expected == nil || expected.Number == nil {
		return false
	}
	parent, err := composite.ParseCertificate(issuer.Raw, issuerDERLimits)
	if err != nil {
		return false
	}
	limits := issuerDERLimits
	limits.MaxBytes = composite.MaxCompositeCRLDERBytes
	signed, err := composite.ParseRevocationList(der, limits)
	if err != nil || signed.VerifySignature(parent.SubjectPublicKey()) != nil {
		return false
	}
	actual, err := signed.Metadata()
	if err != nil || actual.Number == nil || actual.Number.Cmp(expected.Number) != 0 ||
		!bytes.Equal(actual.RawIssuer, issuer.RawSubject) ||
		!bytes.Equal(actual.AuthorityKeyId, issuer.SubjectKeyId) ||
		len(actual.RevokedCertificateEntries) != len(expected.RevokedCertificateEntries) {
		return false
	}
	entries := make(map[string]x509.RevocationListEntry, len(actual.RevokedCertificateEntries))
	for _, entry := range actual.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 {
			return false
		}
		entries[entry.SerialNumber.String()] = entry
	}
	for _, row := range expected.RevokedCertificateEntries {
		if row.SerialNumber == nil {
			return false
		}
		serial := row.SerialNumber.String()
		entry, ok := entries[serial]
		if !ok || entry.ReasonCode != row.ReasonCode ||
			!entry.RevocationTime.Equal(row.RevocationTime.Truncate(time.Second)) {
			return false
		}
		delete(entries, serial)
	}
	return len(entries) == 0
}

func (a *Authority) checkRetiredTarget(opts *RevokeOptions) error {
	if opts == nil || opts.Serial == "" {
		return errors.New("missing revocation target")
	}
	leaf, err := a.db.GetCertificate(opts.Serial)
	issuer := a.retiredIssuer
	if err != nil || leaf == nil || leaf.IsCA || leaf.SerialNumber == nil || leaf.SerialNumber.String() != opts.Serial ||
		!bytes.Equal(leaf.RawIssuer, issuer.RawSubject) || opts.Crt != nil && !bytes.Equal(opts.Crt.Raw, leaf.Raw) {
		return errors.New("unknown revocation target")
	}
	point := a.config.CRL.IDPurl
	if point == "" {
		point = a.config.Audience("/1.0/crl")[0]
	}
	if !slices.Contains(leaf.CRLDistributionPoints, point) {
		return errors.New("retired issuer distribution point mismatch")
	}
	if composite.CheckKEMIssuer(leaf, issuer) == nil {
		return nil
	}
	cert, err := composite.ParseCertificate(leaf.Raw, issuerDERLimits)
	parent, parentErr := composite.ParseCertificate(issuer.Raw, issuerDERLimits)
	if err != nil || parentErr != nil || cert.VerifySignature(parent.SubjectPublicKey()) != nil {
		return errors.New("wrong revocation issuer")
	}
	return nil
}
