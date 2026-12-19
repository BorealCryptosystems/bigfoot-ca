// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

// beginReload pins shared CA storage until the candidate has either been
// adopted or released. Stop closes admission immediately but waits for this
// pin before selecting the authority and finalizer to shut down.
func (ca *CA) beginReload() error {
	ca.lifecycleMu.Lock()
	defer ca.lifecycleMu.Unlock()
	if ca.stopping {
		return errors.New("CA is stopping")
	}
	if ca.reloadDone != nil {
		return errors.New("CA reload is already active")
	}
	ca.reloadDone = make(chan struct{})
	return nil
}

func (ca *CA) endReload() {
	ca.lifecycleMu.Lock()
	if ca.reloadDone != nil {
		close(ca.reloadDone)
		ca.reloadDone = nil
	}
	ca.lifecycleMu.Unlock()
}

func (ca *CA) isStopping() bool {
	ca.lifecycleMu.Lock()
	stopping := ca.stopping
	ca.lifecycleMu.Unlock()
	return stopping
}

func (ca *CA) reloadActive() bool {
	ca.lifecycleMu.Lock()
	active := ca.reloadDone != nil
	ca.lifecycleMu.Unlock()
	return active
}

func (ca *CA) retainAuthority() {
	ca.lifecycleMu.Lock()
	ca.retainedAuthority = true
	ca.lifecycleMu.Unlock()
}

func (ca *CA) hasRetainedAuthority() bool {
	ca.lifecycleMu.Lock()
	retained := ca.retainedAuthority
	ca.lifecycleMu.Unlock()
	return retained
}

// rejectExpiredCandidateLocked is called only while lifecycleMu is held and
// before reopening request admission on a newly adopted authority.
func (ca *CA) rejectExpiredCandidateLocked() error {
	if ca.renewer == nil || ca.renewer.ValidAt(time.Now()) {
		return nil
	}
	ca.stopping = true
	ca.listenerGate.closeForever()
	return errors.New("replacement TLS certificate expired before reload admission reopened")
}

func (ca *CA) markStopping() (<-chan struct{}, *TLSRenewer) {
	ca.lifecycleMu.Lock()
	ca.stopping = true
	if ca.listenerGate != nil {
		ca.listenerGate.closeForever()
	}
	done := ca.reloadDone
	renewer := ca.renewer
	ca.lifecycleMu.Unlock()
	return done, renewer
}

func waitForReloadRetirement(done <-chan struct{}) error {
	if done == nil {
		return nil
	}
	timer := time.NewTimer(server.ServerShutdownTimeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errors.New("CA reload did not retire before shutdown supervision timeout")
	}
}
