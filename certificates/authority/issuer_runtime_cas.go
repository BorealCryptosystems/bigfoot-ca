// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// The local runtime owns serial reservation and effect observation. A remote
// service or linked configuration has no qualified participant for that
// protocol. Refuse before database, KMS or remote client initialization;
// an external service must never silently fall back to a local signer.
func (a *Authority) validateManagedIssuerCAS() error {
	if a.config != nil && a.config.HasIssuerPlan() {
		if a.x509CAService != nil {
			return ErrRevisionRequired
		}
		if err := a.issuerRuntime.CheckConfiguration(a.config); err != nil {
			return err
		}
	}
	if a.issuerRuntime == nil {
		return nil
	}
	refused := &capability.Error{
		Code:   capability.ProviderUnknownCode,
		Reason: "managed issuers require a local CAS with bound effect observation",
	}
	if a.config == nil || a.config.AuthorityConfig == nil ||
		a.linkedCAToken != "" || !a.config.AuthorityConfig.Options.Is(casapi.SoftCAS) {
		return refused
	}
	if err := a.issuerRuntime.bindProvisioners(a.config.AuthorityConfig.Provisioners); err != nil {
		return err
	}
	if a.x509CAService != nil {
		// A provider-controlled Type() assertion is not proof of local behavior.
		software, ok := a.x509CAService.(*softcas.SoftCAS)
		if !ok || software == nil {
			return refused
		}
	}
	return nil
}

// A managed authority with a separately provisioned TLS leaf never opens
// the legacy CA key. Every PKI effect must use its revision-bound catalog.
func (a *Authority) managedServiceTLS() bool {
	return a.UsesIssuerRuntime() && a.config != nil && a.config.ServiceTLS != nil
}

// CheckConfiguration compares a complete explicit service configuration with
// the active revision before opening the authority database or TLS key. This
// read-only check grants no operation and cannot activate a different plan.
func (r *IssuerRuntime) CheckConfiguration(cfg *config.Config) error {
	if r == nil || cfg == nil {
		return ErrRevisionRequired
	}
	plan, err := cfg.ConfiguredIssuerPlan()
	if err != nil {
		return err
	}
	current, err := r.Current()
	if err != nil {
		return err
	}
	store := r.owner.store
	if store.AuthorityID().String() != cfg.AuthorityConfig.AuthorityID {
		return ErrRevisionRequired
	}
	proposal, err := store.LoadProposal(current.Revision.Candidate)
	if err != nil {
		return err
	}
	selected, err := json.Marshal(plan.Spec())
	if err != nil {
		return ErrRevisionRequired
	}
	committed, err := json.Marshal(proposal.Spec)
	if err != nil || !bytes.Equal(selected, committed) {
		return ErrRevisionRequired
	}
	return nil
}
