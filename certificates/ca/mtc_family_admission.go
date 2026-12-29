// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
)

// One optional local admission binding is shared by all selected journals.
// Once a mutation attempt reaches this gate, subsequent binding is refused,
// including after a refusal. The mutex protects only installation and selection of callbacks;
// it is never held during registry checks, journal writes or remote calls.
// Standalone authorities retain their existing unbound admission behavior.
type mtcFamilyAdmission struct {
	mu         sync.Mutex
	started    bool
	appendGate issuer.LocalAppendAdmission
	finishGate issuer.LocalCompletionAdmission
}

func (a *mtcFamilyAdmission) bind(appendGate issuer.LocalAppendAdmission, finishGate issuer.LocalCompletionAdmission) error {
	if a == nil || appendGate == nil || finishGate == nil {
		return issuer.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started || a.appendGate != nil {
		return issuer.ErrInvalid
	}
	a.appendGate, a.finishGate = appendGate, finishGate
	return nil
}

func (a *mtcFamilyAdmission) appendEntry(ctx context.Context, spki []byte, action func() error) error {
	a.mu.Lock()
	a.started = true
	check := a.appendGate
	a.mu.Unlock()
	if check != nil {
		return check(ctx, spki, action)
	}
	return action()
}

func (a *mtcFamilyAdmission) complete(ctx context.Context, spki []byte, action func() error) error {
	a.mu.Lock()
	a.started = true
	check := a.finishGate
	a.mu.Unlock()
	if check != nil {
		return check(ctx, spki, action)
	}
	return action()
}
