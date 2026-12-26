// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// ObservedACMEResult is a verified, released registry result for one exact
// order intent. Its private fields prevent callers from supplying a timestamp
// or replacing the chain. It conveys no signing capability.
type ObservedACMEResult struct {
	binding  ACMEOrderBinding
	csrHash  [32]byte
	issuer   [32]byte
	serial   string
	chain    [][]byte
	observed time.Time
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
	if r == nil || r.observed.IsZero() || r.binding != binding || r.csrHash != csrHash ||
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
	if ctx == nil || a == nil || !a.UsesIssuerRuntime() || a.mtcRole ||
		!binding.Assignment.Valid() || !validACMEBindingText(binding.OrderID) ||
		!validACMEBindingText(binding.AccountID) || !validACMEBindingText(binding.ProvisionerID) ||
		len(csrDER) == 0 || len(csrDER) > issuerDERLimits.MaxBytes ||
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
		return nil, registry.ErrUncertain
	}
	if err != nil {
		return nil, err
	}
	csrHash := sha256.Sum256(csrDER)
	requestHash, err := nativeDigest("acme-request", binding, csrHash)
	if err != nil {
		return nil, err
	}
	proof, err := nativeDigest("acme-proof", binding.OrderID, binding.AccountID, csrHash)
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
	// Deliver rechecks current prohibitions and records release under the
	// conflict guard. Receipt alone would bypass those checks.
	result, err := x.guard.Deliver(ctx, x.store, reserved.ID, account)
	if err != nil {
		return nil, err
	}
	route := nativeRoute{assignment: as, snap: snap}
	chain, err := route.chain(result)
	if err != nil {
		return nil, err
	}
	if err := x.checkPin(); err != nil {
		return nil, err
	}
	encoded := make([][]byte, len(chain))
	for i, cert := range chain {
		encoded[i] = bytes.Clone(cert.Raw)
	}
	return &ObservedACMEResult{
		binding:  binding,
		csrHash:  csrHash,
		issuer:   issuer,
		serial:   serial,
		chain:    encoded,
		observed: state.ResultObservedAt,
	}, nil
}
