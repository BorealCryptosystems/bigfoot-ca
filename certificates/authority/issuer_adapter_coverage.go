// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"maps"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// Bind only public adapter identities, never credentials or mutable provider
// objects. A service fixes these identities for the runtime's whole lifetime.
func (r *IssuerRuntime) bindProvisioners(list provisioner.List) error {
	if r == nil || r.owner == nil || len(list) > registry.MaxPlanBindings {
		return registry.ErrInvalid
	}
	adapters := make(map[string]provisioner.Type, len(list))
	for _, p := range list {
		v := reflect.ValueOf(p)
		if !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil() {
			return registry.ErrInvalid
		}
		if p.GetID() == "" {
			return registry.ErrInvalid
		}
		if _, exists := adapters[p.GetID()]; exists {
			return registry.ErrConflict
		}
		adapters[p.GetID()] = p.GetType()
	}
	o := r.owner
	o.write.Lock()
	defer o.write.Unlock()
	if o.closed || o.adapters != nil && !maps.Equal(o.adapters, adapters) {
		return registry.ErrConflict
	}
	if current := o.current.Load(); current != nil {
		if err := checkAdapterRevocation(adapters, current.publicRevocations); err != nil {
			return err
		}
	}
	o.adapters = adapters
	return nil
}

// OIDC token revocation requires an administrator who also owns the receipt.
// It cannot cover certificates issued to ordinary users. Require the existing
// certificate-holder route instead of widening administrator authority.
func checkAdapterRevocation(adapters map[string]provisioner.Type, grants []RevocationGrant) error {
	var losses []registry.RevocationLoss
	for _, grant := range grants {
		scope := grant.Policy.Scope
		if scope.Protocol == decision.Native && adapters[scope.Provisioner] == provisioner.TypeOIDC &&
			(!grant.Self || !scope.Subject.Algorithm.ValidSigner()) {
			losses = append(losses, registry.RevocationLoss{
				Scope: scope, Reason: "oidc-requires-certificate-holder-revocation",
			})
		}
	}
	if len(losses) != 0 {
		return &registry.RevocationCoverageError{Losses: losses}
	}
	return nil
}
