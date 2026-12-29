// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"sync"
)

// LocalAppendAdmission holds a locally owned key exclusion only while appendEntry
// executes. The callback is the issuer's own bounded nosql journal write, not
// untrusted code. It must be called at most once. No signature or signer RPC
// belongs here; a shared-store write retains its separate session checks.
type LocalAppendAdmission func(ctx context.Context, subjectSPKI []byte, appendEntry func() error) error

type localAppendAdmission struct {
	mu      sync.Mutex
	started bool
	check   LocalAppendAdmission
}

// BindLocalAppendAdmission installs an optional shared local guard before the
// first submission. Replacing or installing it after use is refused, including
// after a failed submission. The exclusion is local to the process regardless
// of the storage driver and does not replace shared-store session admission.
// The guard and its participant stores must outlive the issuer.
func (issuer *Issuer) BindLocalAppendAdmission(check LocalAppendAdmission) error {
	if issuer == nil || issuer.admission == nil || check == nil {
		return ErrInvalid
	}
	issuer.admission.mu.Lock()
	defer issuer.admission.mu.Unlock()
	if issuer.admission.started || issuer.admission.check != nil {
		return ErrInvalid
	}
	issuer.admission.check = check
	return nil
}

func (issuer *Issuer) localAdmission() LocalAppendAdmission {
	issuer.admission.mu.Lock()
	defer issuer.admission.mu.Unlock()
	issuer.admission.started = true
	return issuer.admission.check
}
