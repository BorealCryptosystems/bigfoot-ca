// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

// ACMEKEMSignCallbacks belongs to the authenticated PoP adapter. BeforeSign
// must persist the supplied decision and consume the verified possession proof.
// AfterSign must durably preserve the exact chain before the CA-store write.
type ACMEKEMSignCallbacks struct {
	Serial     string
	BeforeSign func(context.Context) error
	AfterSign  func(context.Context, []*x509.Certificate) error
}

// SignKEM applies initial and current rules to the immutable order SPKI,
// then commits the exact certificate through the selected guarded issuer.
// No CSR, default issuer or alternative subject profile is inferred.
func (p *PreparedACMEIssuer) SignKEM(ctx context.Context, spki []byte, template *x509.Certificate,
	opts provisioner.SignOptions, cb ACMEKEMSignCallbacks, check ACMEFinalizationCheck,
	extra ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if p == nil || p.authority == nil || ctx == nil || template == nil ||
		cb.BeforeSign == nil || cb.AfterSign == nil || check == nil ||
		len(spki) == 0 || len(spki) > issuerDERLimits.MaxBytes || len(cb.Serial) > 48 ||
		!bytes.Equal(template.RawSubjectPublicKeyInfo, spki) {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	serial, ok := new(big.Int).SetString(cb.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 || serial.String() != cb.Serial ||
		serialpolicy.ReservedClassicSQL(serial) {
		return nil, registry.ErrInvalid
	}
	subject, err := mlkem.ParseSPKI(spki)
	if err != nil {
		return nil, err
	}
	exact := bytes.Clone(spki)
	a := p.authority
	if !a.KEMPoPRecoveryAvailable() {
		return nil, registry.ErrStore
	}
	route := p.route
	issue := func(leaf *x509.Certificate, active *provisioner.ACME, _ *casapi.ProvisionerInfo, effective provisioner.SignOptions) ([]*x509.Certificate, error) {
		if active.GetID() != p.binding.ProvisionerID || !a.activeX509Provisioner(active) ||
			leaf.SerialNumber != nil && leaf.SerialNumber.Cmp(serial) != 0 {
			return nil, registry.ErrConflict
		}
		if err := p.initialProvisioner.CheckKEMCertificate(route.profile, leaf, effective); err != nil {
			return nil, errs.ForbiddenErr(err, "initial ACME provisioner policy refused KEM certificate")
		}
		metadata, err := preauthorizedCertificateData(active)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(metadata, p.metadata) {
			return nil, registry.ErrConflict
		}
		leaf.SerialNumber = new(big.Int).Set(serial)
		grant, err := p.subjectAuthorization([32]byte{}, decision.OrderAndKEM, decision.Algorithm{Name: string(subject.Profile())}, leaf)
		if err != nil {
			return nil, err
		}
		var pinned casapi.KEMIssuanceDecision
		x := route.snap.lists
		result, err := x.signers.IssueACMEKEM(ctx, x.guard, x.store, route.snap.revision, grant, exact, leaf,
			func(candidate registry.Authorization) (registry.Authorization, error) {
				classified, err := check(x.store, leaf, candidate)
				if err != nil {
					return registry.Authorization{}, err
				}
				attribution := sha256.Sum256(p.metadata)
				pinned = casapi.KEMIssuanceDecision{
					Serial:            cb.Serial,
					IssuerFingerprint: p.issuer,
					AttributionName:   active.GetName(),
					AttributionHash:   hex.EncodeToString(attribution[:]),
					OrderBinding:      hex.EncodeToString(classified.Original.RequestHash[:]),
				}
				if err := a.pinKEMAdministration(active, &pinned); err != nil {
					return registry.Authorization{}, err
				}
				hash, err := nativeDigest("acme-kem-decision", classified.Original, attribution, pinned.AdminAuthorityID, pinned.AdminRevision)
				if err != nil {
					return registry.Authorization{}, err
				}
				pinned.DecisionHash = hash
				return classified, nil
			},
			func(ctx context.Context, _, _ int) error {
				if !pinned.Valid() {
					return registry.ErrInvalid
				}
				return cb.BeforeSign(casapi.WithKEMIssuanceDecision(ctx, pinned))
			})
		if err != nil {
			return nil, err
		}
		chain, err := route.kemChain(result)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, exact) ||
			chain[0].SerialNumber.String() != cb.Serial || validateKEMOrderIdentity(template, chain[0]) != nil {
			return nil, registry.ErrConflict
		}
		durable, cancel := a.preauthorizedResultContext(ctx)
		defer cancel()
		observed, err := a.ObserveACMEKEMResult(durable, p.binding, exact, pinned)
		if err != nil {
			return nil, err
		}
		if err := cb.AfterSign(context.WithValue(durable, acmeKEMObservationKey{}, observed), chain); err != nil {
			return nil, err
		}
		if err := a.storeKEMChain(active, chain); err != nil {
			return nil, err
		}
		return chain, nil
	}
	chain, prov, err := a.renderKEM(ctx, subject, template, opts, &route, issue, extra...)
	if a.meter != nil {
		a.meter.X509Signed(chain, prov, err)
	}
	return chain, err
}

// kemChain verifies the KEM leaf explicitly, then the signing path under the
// order's immutable registry path. The listener's root set is not substituted.
func (r *nativeRoute) kemChain(result registry.Result) ([]*x509.Certificate, error) {
	path, err := r.snap.lists.store.LoadPath(r.assignment.Path)
	if err != nil {
		return nil, err
	}
	if len(path.DER) == 0 || result.Fingerprint != sha256.Sum256(result.Leaf) {
		return nil, registry.ErrStore
	}
	leaf, _, err := composite.ParseKEMSubjectCertificate(result.Leaf, issuerDERLimits)
	if err != nil {
		return nil, registry.ErrStore
	}
	chain := []*x509.Certificate{leaf}
	for i := len(path.DER) - 1; i >= 0; i-- {
		parent, err := composite.ParseMixedCertificate(path.DER[i], issuerDERLimits)
		if err != nil || !bytes.Equal(leaf.RawIssuer, parent.RawSubject) {
			return nil, registry.ErrStore
		}
		if i == len(path.DER)-1 {
			err = composite.CheckKEMIssuer(leaf, parent)
		} else {
			err = composite.CheckMixedIssuer(leaf.Raw, parent.Raw, issuerDERLimits)
		}
		if err != nil {
			return nil, registry.ErrStore
		}
		if i > 0 || len(path.DER) == 1 {
			chain = append(chain, parent)
		}
		leaf = parent
	}
	return chain, nil
}
