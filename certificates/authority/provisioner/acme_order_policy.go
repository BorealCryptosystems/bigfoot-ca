// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// MaxACMEOrderPolicyBytes confines public constraints within the bounded
// immutable order record. Credentials, templates and webhook secrets are not
// part of this document.
const MaxACMEOrderPolicyBytes = 256 << 10

// ACMEOrderPolicy retains the certificate constraints effective at acceptance.
// It grants no signing right. The current provisioner and registry policies
// must still authorize the same final rendered certificate.
type ACMEOrderPolicy struct {
	Version     int                       `json:"version"`
	Signature   *SignaturePolicy          `json:"signature,omitempty"`
	Names       *policy.X509PolicyOptions `json:"names,omitempty"`
	MinDuration time.Duration             `json:"minDurationNanos"`
	MaxDuration time.Duration             `json:"maxDurationNanos"`
	Enrollment  *KEMEnrollment            `json:"enrollment,omitempty"`
	KEM         *KEMPolicy                `json:"kem,omitempty"`
}

// CaptureOrderPolicy returns a canonical, independent copy of public rules.
// The provisioner must have been initialized by the authority.
func (p *ACME) CaptureOrderPolicy() ([]byte, error) {
	if p == nil || p.ctl == nil || p.ctl.Claimer == nil {
		return nil, errors.New("ACME provisioner policy is unavailable")
	}
	snapshot := ACMEOrderPolicy{
		Version: 1, Signature: p.SignaturePolicy,
		MinDuration: p.ctl.Claimer.MinTLSCertDuration(),
		MaxDuration: p.ctl.Claimer.MaxTLSCertDuration(),
		Enrollment:  p.KEMEnrollment, KEM: p.KEMPolicy,
	}
	if names := p.Options.GetX509Options(); names != nil {
		snapshot.Names = &policy.X509PolicyOptions{
			AllowedNames: names.AllowedNames, DeniedNames: names.DeniedNames,
			AllowWildcardNames: names.AllowWildcardNames,
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	if _, err = ParseACMEOrderPolicy(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ParseACMEOrderPolicy refuses missing, oversized, noncanonical or invalid
// snapshots. An absent snapshot must never become the current policy.
func ParseACMEOrderPolicy(raw []byte) (*ACMEOrderPolicy, error) {
	if len(raw) == 0 || len(raw) > MaxACMEOrderPolicyBytes {
		return nil, errors.New("invalid ACME order policy size")
	}
	var p ACMEOrderPolicy
	if json.Unmarshal(raw, &p) != nil || p.Version != 1 ||
		p.MinDuration <= 0 || p.MaxDuration < p.MinDuration {
		return nil, errors.New("invalid ACME order policy")
	}
	encoded, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errors.New("noncanonical ACME order policy")
	}
	prov := &ACME{SignaturePolicy: p.Signature, KEMEnrollment: p.Enrollment, KEMPolicy: p.KEM}
	if err = prov.ValidateSignaturePolicy(); err != nil {
		return nil, err
	}
	if err = prov.ValidateKEMPolicy(true); err != nil {
		return nil, err
	}
	if _, err = policy.NewX509PolicyEngine(p.Names); err != nil {
		return nil, err
	}
	return &p, nil
}

// CheckSignedCertificate applies initial rules to the actual rendered leaf.
// It neither renders an old template nor invokes a remote service.
func (p *ACMEOrderPolicy) CheckSignedCertificate(issuer string, cert *x509.Certificate, opts SignOptions) error {
	if err := p.checkCertificateConstraints(cert, opts); err != nil {
		return err
	}
	prov := &ACME{SignaturePolicy: p.Signature}
	subject, err := SignatureSubjectName(cert.PublicKey)
	if err != nil || !p.Signature.AllowsOperation(IssueX509) ||
		!AllowsSignatureSubject(prov, issuer, subject) {
		return errors.New("initial ACME subject policy refused certificate")
	}
	return nil
}

// CheckKEMCertificate applies the original PoP method, subject and issuer
// constraints, together with the same names, duration and usage ceilings.
func (p *ACMEOrderPolicy) CheckKEMCertificate(issuer string, cert *x509.Certificate, opts SignOptions) error {
	if err := p.checkCertificateConstraints(cert, opts); err != nil {
		return err
	}
	key, ok := cert.PublicKey.(*mlkem.PublicKey)
	prov := &ACME{SignaturePolicy: p.Signature, KEMEnrollment: p.Enrollment, KEMPolicy: p.KEM}
	if !ok || key == nil || cert.KeyUsage != x509.KeyUsageKeyEncipherment ||
		!p.Signature.AllowsOperation(IssueX509) || !prov.AllowsPoPProfile(string(key.Profile())) ||
		prov.ValidateKEMPolicy(capability.IsComposite(issuer)) != nil {
		return errors.New("initial ACME KEM policy refused certificate")
	}
	return nil
}
func (p *ACMEOrderPolicy) checkCertificateConstraints(cert *x509.Certificate, opts SignOptions) error {
	if p == nil || p.Version != 1 || cert == nil || cert.IsCA ||
		p.MinDuration <= 0 || p.MaxDuration < p.MinDuration || opts.Backdate < 0 || p.MaxDuration > math.MaxInt64-opts.Backdate {
		return errors.New("initial ACME certificate policy is unavailable")
	}
	if err := p.Signature.CheckTemplate(cert); err != nil {
		return err
	}
	if err := newValidityValidator(p.MinDuration, p.MaxDuration).Valid(cert, opts); err != nil {
		return err
	}
	engine, err := policy.NewX509PolicyEngine(p.Names)
	if err != nil {
		return err
	}
	return newX509NamePolicyValidator(engine).Valid(cert, opts)
}
