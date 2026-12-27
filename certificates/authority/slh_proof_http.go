// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

// SLHProofV1Policy returns the effective limits for an active proof route.
// Offline callers may inspect defaults; the HTTP activation gate validates
// the authority identity and backend before any proof is served.
func (a *Authority) SLHProofV1Policy() config.SLHProofPolicy {
	if a == nil || a.config == nil {
		return (&config.Config{}).EffectiveSLHProofPolicy()
	}
	return a.config.EffectiveSLHProofPolicy()
}

// ConfigureSLHProofHTTP enables the proof protocol at the HTTP server
// boundary. Offline authority operations do not require a proof audience or
// an atomic replay store. A backend without a qualified reservation refuses
// the HTTP service before its listener opens.
func (a *Authority) ConfigureSLHProofHTTP() error {
	if a == nil || a.config == nil {
		return errors.New("SLH proof HTTP authority is unavailable")
	}
	if !a.config.SLHProofActive() {
		return nil
	}
	if err := a.config.ValidateSLHProofIdentity(); err != nil {
		return err
	}
	if a.config.DB == nil {
		return errors.New("SLH proof HTTP requires a qualified database")
	}
	store, ok := a.db.(*db.DB)
	if !ok {
		return errors.New("SLH proof HTTP requires a qualified database")
	}
	var replay db.SLHProofReplayStore
	if database.ScopeOf(store.DB) == database.SharedTransactions {
		var err error
		replay, err = store.EnableSharedSLHProofCertificateIndex(a.config.DB.Type,
			a.config.DB.DataSource, a.config.DB.Database)
		if err != nil {
			return err
		}
	} else {
		var err error
		replay, err = db.NewLocalSLHProofReplayStore(store, a.config.DB.Type)
		if err != nil {
			return err
		}
		if err := store.EnableSLHProofCertificateIndex(); err != nil {
			return err
		}
	}
	if err := store.EnableSLHProofHandles(); err != nil {
		return err
	}
	a.slhProofReplay = replay
	return nil
}
