// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// ObserveACMEKEMResult releases only the original guarded result whose exact
// issuance request produced the durable PoP decision. It never signs or
// replaces a missing result; an unknown effect remains uncertain.
func (a *Authority) ObserveACMEKEMResult(ctx context.Context, binding ACMEOrderBinding,
	spki []byte, pinned casapi.KEMIssuanceDecision,
) (*ObservedACMEResult, error) {
	if len(spki) == 0 || len(spki) > issuerDERLimits.MaxBytes || !pinned.Valid() || pinned.OrderBinding == "" {
		return nil, registry.ErrInvalid
	}
	if _, err := mlkem.ParseSPKI(spki); err != nil {
		return nil, err
	}
	if _, err := boundKEMAttribution(binding, pinned); err != nil {
		return nil, err
	}
	return a.observeACMEIssuance(ctx, binding, nil, spki, pinned, true)
}

// KEMResultTime verifies the private observation against the complete PoP
// binding and exact DER. It cannot turn a caller-supplied time into evidence.
func (r *ObservedACMEResult) KEMResultTime(binding ACMEOrderBinding, spki []byte,
	pinned casapi.KEMIssuanceDecision, chain [][]byte,
) (time.Time, error) {
	if r == nil || len(spki) == 0 || len(spki) > issuerDERLimits.MaxBytes ||
		r.observed.IsZero() || r.binding != binding || r.kemDecision != pinned ||
		r.kemSPKIHash != sha256.Sum256(spki) || r.kemSPKIHash == ([32]byte{}) ||
		len(chain) != len(r.chain) {
		return time.Time{}, registry.ErrConflict
	}
	for i := range chain {
		if !bytes.Equal(chain[i], r.chain[i]) {
			return time.Time{}, registry.ErrConflict
		}
	}
	return r.observed, nil
}

// ConfirmACMEKEMStored stores only an observed original result, after checking
// the active provisioner. The registry already verifies the retained issuer
// path and current prohibitions; the default listener roots are irrelevant.
func (a *Authority) ConfirmACMEKEMStored(ctx context.Context, binding ACMEOrderBinding,
	spki []byte, pinned casapi.KEMIssuanceDecision, result *ObservedACMEResult,
) error {
	if ctx == nil || a == nil || !a.UsesIssuerRuntime() || !a.KEMPoPRecoveryAvailable() {
		return registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw := result.Chain()
	if _, err := result.KEMResultTime(binding, spki, pinned, raw); err != nil {
		return err
	}
	// A stale proof does not bypass a prohibition introduced since observation.
	current, err := a.ObserveACMEKEMResult(ctx, binding, spki, pinned)
	if err != nil {
		return err
	}
	if _, err = current.KEMResultTime(binding, spki, pinned, raw); err != nil {
		return err
	}
	prov, err := a.LoadProvisionerByID(binding.ProvisionerID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrACMEResultWithheld, err)
	}
	p, ok := provisioner.AuthenticatedProvisioner(prov).(*provisioner.ACME)
	if !ok || !a.activeX509Provisioner(p) {
		return fmt.Errorf("%w: active ACME provisioner unavailable", ErrACMEResultWithheld)
	}
	historical, err := boundKEMAttribution(binding, pinned)
	if err != nil {
		return err
	}
	chain := make([]*x509.Certificate, len(raw))
	leaf, key, err := composite.ParseKEMSubjectCertificate(raw[0], issuerDERLimits)
	if err != nil {
		return err
	}
	if !p.AllowsPoPProfile(string(key.Profile())) {
		return fmt.Errorf("%w: current provisioner refuses KEM profile", ErrACMEResultWithheld)
	}
	if err := p.SignaturePolicy.CheckTemplate(leaf); err != nil {
		return fmt.Errorf("%w: %w", ErrACMEResultWithheld, err)
	}
	chain[0] = leaf
	for i := 1; i < len(raw); i++ {
		chain[i], err = composite.ParseMixedCertificate(raw[i], issuerDERLimits)
		if err != nil {
			return err
		}
	}
	return a.storeKEMChain(historical, chain)
}

// boundKEMAttribution reconstructs only public storage attribution. This
// uninitialized value never supplies an authorization decision. The bound
// provisioner ID and constant ACME type cannot be selected by its name.
func boundKEMAttribution(binding ACMEOrderBinding, pinned casapi.KEMIssuanceDecision) (*provisioner.ACME, error) {
	if !validACMEBindingText(binding.ProvisionerID) || !pinned.Valid() || pinned.OrderBinding == "" {
		return nil, registry.ErrInvalid
	}
	historical := &provisioner.ACME{
		ID:   binding.ProvisionerID,
		Type: "ACME",
		Name: pinned.AttributionName,
	}
	metadata, err := preauthorizedCertificateData(historical)
	if err != nil {
		return nil, err
	}
	attribution := sha256.Sum256(metadata)
	if pinned.AttributionHash != hex.EncodeToString(attribution[:]) {
		return nil, registry.ErrConflict
	}
	return historical, nil
}

type acmeKEMObservationKey struct{}

// ACMEKEMResultFromContext returns only the verified registry observation
// supplied to the prepared issuer's AfterSign callback. A plain context has
// no proof; callers cannot supply a timestamp through this API.
func ACMEKEMResultFromContext(ctx context.Context) *ObservedACMEResult {
	if ctx == nil {
		return nil
	}
	result, _ := ctx.Value(acmeKEMObservationKey{}).(*ObservedACMEResult)
	return result
}
