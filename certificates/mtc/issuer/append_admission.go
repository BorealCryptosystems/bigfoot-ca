// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"sync"
)

// LocalAppendAdmission holds a locally owned key exclusion only while appendEntry
// executes. The callback is the issuer's own single nosql journal write, not
// untrusted code. It must be called at most once. No signature or signer RPC
// belongs here; a shared-store write retains its separate session checks.
type LocalAppendAdmission func(ctx context.Context, subjectSPKI []byte, appendEntry func() error) error

// LocalCompletionAdmission protects only the first local persistence of the
// already verified public certificate. It calls complete at most once under
// the subject-key exclusion, without signing, network calls or replay.
type LocalCompletionAdmission func(ctx context.Context, subjectSPKI []byte, complete func() error) error

type localAppendAdmission struct {
	mu       sync.Mutex
	started  bool
	check    LocalAppendAdmission
	complete LocalCompletionAdmission
}

// BindLocalAppendAdmission installs an optional shared local guard before the
// first submission. Replacing or installing it after use is refused, including
// after a failed submission. The exclusion is local to the process regardless
// of the storage driver and does not replace shared-store session admission.
// The guard and its participant stores must outlive the issuer.
func (issuer *Issuer) BindLocalAppendAdmission(check LocalAppendAdmission) error {
	return issuer.bindLocalAdmissions(check, nil)
}

// BindLocalKeyAdmission binds both append and first-completion checks before
// any submission. Installation is atomic and single-use. A stored historical
// certificate remains readable without this new-publication permission.
// Both callbacks and their participant stores must outlive the issuer.
func (issuer *Issuer) BindLocalKeyAdmission(appendCheck LocalAppendAdmission, completionCheck LocalCompletionAdmission) error {
	if completionCheck == nil {
		return ErrInvalid
	}
	return issuer.bindLocalAdmissions(appendCheck, completionCheck)
}

func (issuer *Issuer) bindLocalAdmissions(check LocalAppendAdmission, completion LocalCompletionAdmission) error {
	if issuer == nil || issuer.admission == nil || check == nil {
		return ErrInvalid
	}
	issuer.admission.mu.Lock()
	defer issuer.admission.mu.Unlock()
	if issuer.admission.started || issuer.admission.check != nil {
		return ErrInvalid
	}
	issuer.admission.check = check
	issuer.admission.complete = completion
	return nil
}

func (issuer *Issuer) localCompletionAdmission() LocalCompletionAdmission {
	if issuer.admission == nil {
		return nil
	}
	issuer.admission.mu.Lock()
	defer issuer.admission.mu.Unlock()
	issuer.admission.started = true
	return issuer.admission.complete
}

func (issuer *Issuer) localAdmission() LocalAppendAdmission {
	issuer.admission.mu.Lock()
	defer issuer.admission.mu.Unlock()
	issuer.admission.started = true
	return issuer.admission.check
}
