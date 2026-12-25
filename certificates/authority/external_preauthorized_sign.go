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
	"fmt"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// ExternalSignCallbacks bind one durable provider claim to its exact result.
// BeforeSign must commit a one-use claim. AfterSign records and stores the
// response before the caller can report ACME success.
type ExternalSignCallbacks struct {
	OperationID string
	BeforeSign  func(context.Context, ExternalApprovedTemplate) error
	AfterSign   func(context.Context, [][]byte, []byte, ExternalApprovedTemplate) error
}

// ExternalApprovedTemplate snapshots policy-bearing fields before the CAS
// receives the mutable x509.Certificate template.
type ExternalApprovedTemplate struct {
	notBefore time.Time
	notAfter  time.Time
	subject   string
	keyUsage  x509.KeyUsage
	extUses   []x509.ExtKeyUsage
	policies  []string
}

type externalApprovedWire struct {
	NotBefore time.Time          `json:"notBefore"`
	NotAfter  time.Time          `json:"notAfter"`
	Subject   string             `json:"subject"`
	KeyUsage  x509.KeyUsage      `json:"keyUsage"`
	ExtUses   []x509.ExtKeyUsage `json:"extUses"`
	Policies  []string           `json:"policies"`
}

// MarshalBinary returns a bounded canonical approval snapshot for the claim.
func (approved ExternalApprovedTemplate) MarshalBinary() ([]byte, error) {
	if approved.notBefore.IsZero() ||
		!approved.notBefore.Before(approved.notAfter) ||
		len(approved.subject) > 2048 || len(approved.extUses) > 64 ||
		len(approved.policies) > 64 {
		return nil, errors.New("external approved template exceeds limit")
	}
	wire, err := json.Marshal(externalApprovedWire{
		NotBefore: approved.notBefore, NotAfter: approved.notAfter,
		Subject: approved.subject, KeyUsage: approved.keyUsage,
		ExtUses: approved.extUses, Policies: approved.policies,
	})
	if err != nil || len(wire) > 4<<10 {
		return nil, errors.New("external approved template exceeds storage limit")
	}
	return wire, nil
}

// ParseExternalApprovedTemplate rejects noncanonical, unknown and duplicated
// fields before a signer-free reconciliation reuses an approval snapshot.
func ParseExternalApprovedTemplate(wire []byte) (ExternalApprovedTemplate, error) {
	if len(wire) == 0 || len(wire) > 4<<10 {
		return ExternalApprovedTemplate{}, errors.New("external approved template is invalid")
	}
	var decoded externalApprovedWire
	if json.Unmarshal(wire, &decoded) != nil {
		return ExternalApprovedTemplate{}, errors.New("external approved template is invalid")
	}
	approved := ExternalApprovedTemplate{
		notBefore: decoded.NotBefore, notAfter: decoded.NotAfter,
		subject: decoded.Subject, keyUsage: decoded.KeyUsage,
		extUses:  slices.Clone(decoded.ExtUses),
		policies: slices.Clone(decoded.Policies),
	}
	reencoded, err := approved.MarshalBinary()
	if err != nil || !bytes.Equal(wire, reencoded) {
		return ExternalApprovedTemplate{}, errors.New("external approved template is noncanonical")
	}
	return approved, nil
}

// Digest binds a durable validation decision to the policy fields captured
// before the provider received the mutable certificate template.
func (approved ExternalApprovedTemplate) Digest() [32]byte {
	wire, err := approved.MarshalBinary()
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(wire)
}

func snapshotExternalApprovedTemplate(template *x509.Certificate) ExternalApprovedTemplate {
	approved := ExternalApprovedTemplate{
		notBefore: template.NotBefore.Truncate(time.Second),
		notAfter:  template.NotAfter.Truncate(time.Second),
		subject:   template.Subject.String(),
		keyUsage:  template.KeyUsage,
		extUses:   slices.Clone(template.ExtKeyUsage),
	}
	for _, policy := range template.PolicyIdentifiers {
		approved.policies = append(approved.policies, policy.String())
	}
	for _, policy := range template.Policies {
		approved.policies = append(approved.policies, policy.String())
	}
	slices.Sort(approved.policies)
	approved.policies = slices.Compact(approved.policies)
	return approved
}

// PreparedExternalSign snapshots trusted roots for an ACME operation. It
// leaves serial and direct issuer selection to the configured native CAS.
type PreparedExternalSign struct {
	authority *Authority
	rootsDER  [][]byte
}

// ExternalSigningConfigured selects the native CAS result path before an
// order reserves an intent. An invalid external configuration still selects
// that path so it fails closed instead of invoking a different signer.
func (a *Authority) ExternalSigningConfigured() bool {
	if a == nil || a.x509CAService == nil {
		return false
	}
	switch casapi.TypeOf(a.x509CAService) {
	case casapi.CloudCAS, casapi.StepCAS, casapi.VaultCAS:
		return true
	default:
		return false
	}
}

func (a *Authority) PrepareExternalSign() (*PreparedExternalSign, error) {
	if a.UsesIssuerRuntime() {
		return nil, ErrRevisionRequired
	}
	if a == nil || a.mtcRole || a.x509CAService == nil {
		return nil, errors.New("external signing is unavailable")
	}
	switch casapi.TypeOf(a.x509CAService) {
	case casapi.CloudCAS, casapi.StepCAS, casapi.VaultCAS:
	default:
		return nil, errors.New("native external CAS is unavailable")
	}
	if len(a.rootX509Certs) == 0 || len(a.rootX509Certs) > 16 {
		return nil, errors.New("external trust root count is invalid")
	}
	prepared := &PreparedExternalSign{authority: a}
	rootBytes := 0
	for _, root := range a.rootX509Certs {
		if root == nil || len(root.Raw) == 0 ||
			len(root.Raw) > 64<<10 || !root.IsCA ||
			root.CheckSignatureFrom(root) != nil {
			return nil, errors.New("external trust root is invalid")
		}
		rootBytes += len(root.Raw)
		if rootBytes > 512<<10 {
			return nil, errors.New("external trust roots exceed limit")
		}
		prepared.rootsDER = append(prepared.rootsDER,
			bytes.Clone(root.Raw))
	}
	return prepared, nil
}

func (p *PreparedExternalSign) TrustedRootsDER() [][]byte {
	if p == nil {
		return nil
	}
	roots := make([][]byte, len(p.rootsDER))
	for index, der := range p.rootsDER {
		roots[index] = bytes.Clone(der)
	}
	return roots
}

func (p *PreparedExternalSign) SignX509(ctx context.Context,
	csr *x509.CertificateRequest, signOpts provisioner.SignOptions,
	callbacks ExternalSignCallbacks,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if p == nil || p.authority == nil || csr == nil ||
		ctx == nil || ctx.Err() != nil ||
		callbacks.OperationID == "" || callbacks.BeforeSign == nil ||
		callbacks.AfterSign == nil {
		return nil, errors.New("external signing callbacks are invalid")
	}
	a := p.authority
	chain, prov, err := a.signX509WithIssuer(ctx, csr, signOpts,
		func(leaf *x509.Certificate, selected provisioner.Interface,
			info *casapi.ProvisionerInfo,
		) ([]*x509.Certificate, error) {
			if selected != nil {
				selected = wrapProvisioner(selected, nil)
			}
			data, err := preauthorizedCertificateData(selected)
			if err != nil {
				return nil, err
			}
			approved := snapshotExternalApprovedTemplate(leaf)
			if err := callbacks.BeforeSign(ctx, approved); err != nil {
				return nil, err
			}
			lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(
				a.config.AuthorityConfig.Backdate.Duration))
			response, err := a.x509CAService.CreateCertificate(
				&casapi.CreateCertificateRequest{
					Template: leaf, CSR: csr, Lifetime: lifetime,
					Backdate:  a.config.AuthorityConfig.Backdate.Duration,
					RequestID: callbacks.OperationID, Provisioner: info,
				})
			if err != nil {
				return nil, err
			}
			if response == nil || response.Certificate == nil {
				return nil, errors.New("external CAS response is incomplete")
			}
			if err := a.validateMLDSAIssuanceResponse(
				a.config.AuthorityConfig.X509Profile, csr, response); err != nil {
				return nil, err
			}
			if len(response.CertificateChain) > 32 {
				return nil, errors.New("external CAS chain exceeds storage bound")
			}
			full := append([]*x509.Certificate{response.Certificate},
				response.CertificateChain...)
			der := make([][]byte, len(full))
			for index, certificate := range full {
				if certificate != nil {
					der[index] = bytes.Clone(certificate.Raw)
				}
			}
			resultContext, cancel := a.preauthorizedResultContext(ctx)
			defer cancel()
			if err := callbacks.AfterSign(resultContext, der, data,
				approved); err != nil {
				return nil, err
			}
			return full, nil
		}, extraOpts...)
	a.meter.X509Signed(chain, prov, err)
	return chain, err
}

// The provider may shorten validity or restrict uses, but may not widen
// either property beyond the policy-approved unsigned template.
func ValidateExternalIssuedTemplate(approved ExternalApprovedTemplate,
	issued *x509.Certificate,
) error {
	if issued == nil || issued.IsCA ||
		issued.NotBefore.Before(approved.notBefore) ||
		issued.NotAfter.After(approved.notAfter) ||
		!issued.NotBefore.Before(issued.NotAfter) ||
		issued.KeyUsage&^approved.keyUsage != 0 ||
		issued.Subject.String() != approved.subject ||
		len(issued.UnhandledCriticalExtensions) != 0 {
		return errors.New("external CAS certificate exceeds approved template")
	}
	if len(approved.extUses) != 0 {
		if len(issued.ExtKeyUsage) == 0 ||
			len(issued.UnknownExtKeyUsage) != 0 {
			return errors.New("external CAS extended uses exceed approved template")
		}
		for _, use := range issued.ExtKeyUsage {
			if !slices.Contains(approved.extUses, use) {
				return errors.New("external CAS extended use differs from template")
			}
		}
	} else if len(issued.UnknownExtKeyUsage) != 0 {
		return errors.New("external CAS unknown extended use")
	}
	policies := make([]string, 0, len(issued.PolicyIdentifiers))
	for _, policy := range issued.PolicyIdentifiers {
		policies = append(policies, policy.String())
	}
	slices.Sort(policies)
	for _, policy := range policies {
		if !slices.Contains(approved.policies, policy) {
			return fmt.Errorf("external CAS policy %s exceeds approved template", policy)
		}
	}
	return nil
}

// StoreClassicExternalCertificate is the exact CA-store consumer for a
// verified provider result. It never invokes the external CAS.
func (a *Authority) StoreClassicExternalCertificate(ctx context.Context,
	result authoritydb.ClassicExternalCACertificate,
) error {
	if a == nil || a.mtcRole || ctx == nil || ctx.Err() != nil {
		return errors.New("external CA store is unavailable")
	}
	store, ok := a.db.(interface {
		StoreClassicExternalCertificate(authoritydb.ClassicExternalCACertificate) error
	})
	if !ok {
		return errors.New("external CA store is unavailable")
	}
	return store.StoreClassicExternalCertificate(result)
}
