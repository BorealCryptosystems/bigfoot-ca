// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// BindMTCAppendGuard connects an MTC issuer to the process-local guard containing
// its real participant and the associated X.509 registries. Call after New,
// MTCParticipant and NewGuardWithMTC, before Run or any submission. Installation
// is single-use. The caller owns the guard and stores until after CA.Stop.
// Standalone authorities without a shared local participant set do not require
// this binding. Shared-store journals also retain their nosql session checks;
// the key guard does not replace the journal owner or extend across signer RPCs.
func (ca *CA) BindMTCAppendGuard(ctx context.Context, guard *registry.Guard) error {
	if ca == nil || ca.mtc == nil || ctx == nil || guard == nil {
		return errMTCServices
	}
	ca.mtc.mu.Lock()
	defer ca.mtc.mu.Unlock()
	if ca.mtc.stopped || ca.mtc.done != nil || ca.mtc.participant == nil {
		return errMTCServices
	}
	participant, err := ca.mtc.participant.MTCIdentity()
	if err != nil {
		return err
	}
	if err := guard.CheckMTCJournal(ctx, participant.Domain); err != nil {
		return err
	}
	return ca.mtc.runtime.Issuer.BindLocalAppendAdmission(func(ctx context.Context, spki []byte, appendEntry func() error) error {
		key, err := identity.ParseSPKI(spki)
		if err != nil {
			return errMTCServices
		}
		return guard.WithMTCAppend(ctx, participant.Domain, key, appendEntry)
	})
}
