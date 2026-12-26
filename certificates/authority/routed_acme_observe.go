// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// ErrACMEIntentUnobserved identifies an absent registry entry, not proof that
// signing did not occur. A caller may terminate a local reservation only with
// an atomic exclusion of both the one-use departure and the signed result.
var ErrACMEIntentUnobserved = fmt.Errorf("ACME registry intent not observed: %w", registry.ErrUncertain)

// ErrACMEResultWithheld distinguishes a current delivery prohibition from a
// malformed binding or failed store. The original effect remains recorded;
// this refusal grants neither a replacement signature nor a public result.
var ErrACMEResultWithheld = fmt.Errorf("ACME result delivery is withheld: %w", registry.ErrConflict)

// ObservedACMEResult is a verified, released registry result for one exact
// order intent. Its private fields prevent callers from supplying a timestamp
// or replacing the chain. It conveys no signing capability.
type ObservedACMEResult struct {
	binding     ACMEOrderBinding
	kemDecision casapi.KEMIssuanceDecision
	kemSPKIHash [32]byte
	csrHash     [32]byte
	issuer      [32]byte
	serial      string
	chain       [][]byte
	observed    time.Time
}

// Chain returns a private, leaf-first copy of the original public chain.
func (r *ObservedACMEResult) Chain() [][]byte {
	if r == nil {
		return nil
	}
	result := make([][]byte, len(r.chain))
	for i := range r.chain {
		result[i] = bytes.Clone(r.chain[i])
	}
	return result
}

// ResultTime validates all intent and result bindings before returning the
// store's original observation time. A caller cannot assert early completion
// using an unverified wall clock or certificate validity field.
func (r *ObservedACMEResult) ResultTime(binding ACMEOrderBinding, csrHash, issuer [32]byte,
	serial string, chain [][]byte,
) (time.Time, error) {
	if r == nil || r.kemSPKIHash != ([32]byte{}) || r.observed.IsZero() || r.binding != binding || r.csrHash != csrHash ||
		r.issuer != issuer || r.serial != serial || len(chain) != len(r.chain) {
		return time.Time{}, registry.ErrConflict
	}
	for i := range chain {
		if !bytes.Equal(chain[i], r.chain[i]) {
			return time.Time{}, registry.ErrConflict
		}
	}
	return r.observed, nil
}

// ObserveACMEResult recovers an already issued result without preparing or
// invoking a signer. The authenticated adapter must supply the stored order's
// account and provisioner, never an untrusted request selector. Missing or
// uncertain results prove no absence of effect and grant no retry.
func (a *Authority) ObserveACMEResult(ctx context.Context, binding ACMEOrderBinding,
	csrDER []byte, serial string, issuer [32]byte,
) (*ObservedACMEResult, error) {
	if len(csrDER) == 0 || len(csrDER) > issuerDERLimits.MaxBytes {
		return nil, registry.ErrInvalid
	}
	return a.observeACMEIssuance(ctx, binding, csrDER, nil, casapi.KEMIssuanceDecision{Serial: serial, IssuerFingerprint: issuer}, true)
}

// InspectACMEResult checks the exact stored intent and current prohibitions
// for startup diagnosis. It returns only the original observation time, never
// a chain or a release capability, and does not change the delivery record.
func (a *Authority) InspectACMEResult(ctx context.Context, binding ACMEOrderBinding,
	csrDER []byte, serial string, issuer [32]byte,
) (time.Time, error) {
	if len(csrDER) == 0 || len(csrDER) > issuerDERLimits.MaxBytes {
		return time.Time{}, registry.ErrInvalid
	}
	result, err := a.observeACMEIssuance(ctx, binding, csrDER, nil,
		casapi.KEMIssuanceDecision{Serial: serial, IssuerFingerprint: issuer}, false)
	if err != nil {
		return time.Time{}, err
	}
	return result.observed, nil
}

func (a *Authority) observeACMEIssuance(ctx context.Context, binding ACMEOrderBinding,
	csrDER, kemSPKI []byte, pinned casapi.KEMIssuanceDecision, release bool,
) (*ObservedACMEResult, error) {
	serial, issuer := pinned.Serial, pinned.IssuerFingerprint
	if ctx == nil || a == nil || !a.UsesIssuerRuntime() || a.mtcRole ||
		!binding.Assignment.Valid() || !validACMEBindingText(binding.OrderID) ||
		!validACMEBindingText(binding.AccountID) || !validACMEBindingText(binding.ProvisionerID) ||
		serial == "" || len(serial) > 48 || issuer == [32]byte{} {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snap := a.issuerRuntime.snapshot()
	if snap == nil {
		return nil, ErrRevisionRequired
	}
	x := snap.lists
	if err := x.checkPin(); err != nil {
		return nil, err
	}
	as := binding.Assignment
	if as.Authority != x.store.AuthorityID() || as.Epoch != x.store.Epoch() {
		return nil, registry.ErrConflict
	}
	account := sha256.Sum256([]byte(binding.AccountID))
	order := sha256.Sum256([]byte(binding.OrderID))
	reserved, err := x.store.ByIntent(registry.ACME, order, account)
	if errors.Is(err, registry.ErrMissing) {
		return nil, ErrACMEIntentUnobserved
	}
	if err != nil {
		return nil, err
	}
	csrHash := sha256.Sum256(csrDER)
	if len(kemSPKI) != 0 {
		csrHash = [32]byte{}
	}
	requestHash, err := binding.RequestDigest(csrHash)
	if err != nil {
		return nil, err
	}
	proof, err := nativeDigest("acme-proof", binding.OrderID, binding.AccountID, csrHash)
	if len(kemSPKI) != 0 {
		proof, err = nativeDigest("acme-kem-proof", binding.OrderID, binding.AccountID, sha256.Sum256(kemSPKI))
	}
	if err != nil {
		return nil, err
	}
	request := reserved.Request
	if reserved.Historical || request.Protocol != registry.ACME || request.Assignment != as ||
		request.Intent != order || request.Order != order || request.Account != account ||
		request.Principal != account || request.Provisioner != sha256.Sum256([]byte(binding.ProvisionerID)) ||
		request.CSRHash != csrHash || request.Path != as.Path || request.Serial != serial ||
		request.RequestHash != requestHash ||
		request.Proof != proof {
		return nil, registry.ErrConflict
	}
	if len(kemSPKI) != 0 {
		raw, err := hex.DecodeString(pinned.AttributionHash)
		if err != nil || len(raw) != 32 {
			return nil, registry.ErrInvalid
		}
		var attribution [32]byte
		copy(attribution[:], raw)
		hash, err := nativeDigest("acme-kem-decision", request, attribution, pinned.AdminAuthorityID, pinned.AdminRevision)
		if err != nil || hash != pinned.DecisionHash || !bytes.Equal(kemSPKI, request.SPKI) ||
			pinned.OrderBinding != hex.EncodeToString(requestHash[:]) {
			return nil, registry.ErrConflict
		}
	}
	path, err := x.store.LoadPath(as.Path)
	if errors.Is(err, registry.ErrMissing) {
		return nil, registry.ErrStore
	}
	if err != nil {
		return nil, err
	}
	if len(path.DER) == 0 || sha256.Sum256(path.DER[len(path.DER)-1]) != issuer {
		return nil, registry.ErrConflict
	}
	state, err := x.guard.Observe(x.store, reserved.ID)
	if err != nil {
		return nil, err
	}
	switch state.State {
	case registry.EffectReserved, registry.EffectUncertain:
		return nil, registry.ErrUncertain
	case registry.EffectIssued:
		if state.ResultObservedAt.IsZero() {
			return nil, registry.ErrUncertain
		}
	default:
		return nil, registry.ErrConflict
	}
	// Inspect the immutable result and current subject restrictions before
	// recording release. A receipt alone never authorizes delivery.
	result, err := x.store.Receipt(reserved.ID)
	if err != nil {
		return nil, err
	}
	route := nativeRoute{assignment: as, snap: snap}
	var chain []*x509.Certificate
	if len(kemSPKI) != 0 {
		chain, err = route.kemChain(result)
	} else {
		chain, err = route.chain(result)
	}
	if err != nil {
		return nil, err
	}
	if err := a.checkACMEResultPolicy(binding, chain[0], chain[1], len(kemSPKI) != 0); err != nil {
		return nil, err
	}
	// The guard rechecks the current key and issuer prohibitions under its
	// conflict exclusion. Only its exact original result can leave this call.
	var released registry.Result
	if release {
		released, err = x.guard.Deliver(ctx, x.store, reserved.ID, account)
	} else {
		err = x.guard.CheckDelivery(ctx, x.store, reserved.ID, account)
	}
	if errors.Is(err, registry.ErrConflict) {
		return nil, fmt.Errorf("%w: %w", ErrACMEResultWithheld, err)
	}
	if err != nil {
		return nil, err
	}
	if release && (released.ID != result.ID || released.Fingerprint != result.Fingerprint ||
		!bytes.Equal(released.Leaf, result.Leaf)) {
		return nil, registry.ErrStore
	}
	if err := x.checkPin(); err != nil {
		return nil, err
	}
	encoded := make([][]byte, len(chain))
	for i, cert := range chain {
		encoded[i] = bytes.Clone(cert.Raw)
	}
	observation := &ObservedACMEResult{
		binding:  binding,
		csrHash:  csrHash,
		issuer:   issuer,
		serial:   serial,
		chain:    encoded,
		observed: state.ResultObservedAt,
	}
	if len(kemSPKI) != 0 {
		observation.kemDecision = pinned
		observation.kemSPKIHash = sha256.Sum256(kemSPKI)
	}
	return observation, nil
}
