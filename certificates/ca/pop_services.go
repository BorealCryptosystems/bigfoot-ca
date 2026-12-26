// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"log"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

type popServices struct {
	cancel  context.CancelFunc
	done    chan struct{}
	release func()
}

type popSignedRecovery func(context.Context, time.Time, int, int) error

func startPoPServices(ctx context.Context, database *acmeNoSQL.DB,
	options *config.ACMEPoPConfig,
	recoveryAuthority *authority.Authority,
) (*popServices, error) {
	var recoverSigned popSignedRecovery
	if recoveryAuthority != nil {
		if !recoveryAuthority.KEMPoPRecoveryAvailable() {
			return nil, errors.New("ACME PoP authority storage cannot be reconciled")
		}
		recoverSigned = func(ctx context.Context, now time.Time,
			start, count int,
		) error {
			if err := database.RecoverBoundPoPBatch(ctx, start, count, recoveryAuthority); err != nil {
				return err
			}
			return database.RecoverSignedPoPBatch(ctx, now, start, count,
				recoveryAuthority.ConfirmKEMPoPStored)
		}
	}
	return startPoPServicesWithRecovery(ctx, database, options, recoverSigned)
}

// startPoPServicesWithRecovery isolates the startup transition so a failed
// signed recovery can be fault-injected without replacing the real store.
func startPoPServicesWithRecovery(ctx context.Context,
	database *acmeNoSQL.DB, options *config.ACMEPoPConfig,
	recoverSigned popSignedRecovery,
) (*popServices, error) {
	if database == nil || options == nil {
		return nil, errors.New("ACME PoP configuration or database is absent")
	}
	if err := options.Validate(); err != nil {
		return nil, err
	}
	if err := database.SetPoPSQLConflictRetries(options.SQLConflictRetries); err != nil {
		return nil, err
	}
	release, err := database.AcquirePoPLease()
	if err != nil {
		return nil, err
	}
	startupComplete := false
	defer func() {
		if !startupComplete {
			database.ClosePoP()
			release()
		}
	}()
	if err := database.ConfigurePoP(options.MaxActiveOrders,
		options.MaxActivePerAccount, options.MaxStoredOrderBytes); err != nil {
		return nil, err
	}
	if err := database.ReconcilePoP(ctx, time.Now()); err != nil {
		return nil, err
	}
	if recoverSigned != nil {
		if err := recoverSigned(ctx, time.Now(), 0,
			options.MaxActiveOrders); err != nil {
			return nil, err
		}
	}
	workerContext, cancel := context.WithCancel(context.Background())
	services := &popServices{
		cancel: cancel, done: make(chan struct{}), release: release,
	}
	go func() {
		defer close(services.done)
		defer database.ClosePoP()
		ticker := time.NewTicker(time.Duration(options.SweepIntervalSeconds) *
			time.Second)
		defer ticker.Stop()
		cursor := 0
		needsReconcile := false
		reconcileErrorLogged := false
		for {
			select {
			case <-workerContext.Done():
				return
			case now := <-ticker.C:
				if needsReconcile {
					if err := database.ReconcilePoP(workerContext, now); err != nil {
						if workerContext.Err() != nil {
							return
						}
						if !reconcileErrorLogged {
							log.Printf("ACME PoP reconciliation failed: %v", err)
							reconcileErrorLogged = true
						}
						continue
					}
					log.Print("ACME PoP reconciliation restored service")
					needsReconcile = false
					reconcileErrorLogged = false
					cursor = 0
				}
				if err := database.SweepPoPBatch(workerContext, now,
					cursor, options.SweepBatchSize); err != nil {
					if workerContext.Err() != nil {
						return
					}
					log.Printf("ACME PoP upkeep closed admission: %v", err)
					needsReconcile = true
					continue
				}
				if recoverSigned != nil {
					if err := recoverSigned(workerContext, now, cursor,
						options.SweepBatchSize); err != nil {
						log.Printf("ACME PoP signed recovery pending: %v", err)
					}
				}
				cursor = (cursor + options.SweepBatchSize) %
					options.MaxActiveOrders
			}
		}
	}()
	startupComplete = true
	return services, nil
}

func (p *popServices) stop() error {
	return p.stopWithin(server.ServerShutdownTimeout)
}

func (p *popServices) stopWithin(maxWait time.Duration) error {
	if p == nil {
		return nil
	}
	p.cancel()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
		return errors.New("ACME PoP shutdown incomplete; database remains open")
	}
}
