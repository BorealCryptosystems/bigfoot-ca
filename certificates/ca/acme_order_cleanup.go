// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
	"golang.org/x/sync/errgroup"
)

const orderV3CleanupBatch = 64
const orderV3SLHRecoveryBatch = 32

func (ca *CA) startOrderV3Cleanup(ctx context.Context, group *errgroup.Group,
	store *acmeNoSQL.DB, interval time.Duration,
) error {
	if ca == nil || ctx == nil || group == nil || store == nil ||
		interval <= 0 {
		return errors.New("invalid ACME order cleanup startup")
	}
	ca.orderCleanupMu.Lock()
	defer ca.orderCleanupMu.Unlock()
	select {
	case <-ca.compactStop:
		return errors.New("ACME order cleanup cannot start during shutdown")
	default:
	}
	if ca.orderCleanupDone != nil {
		return errors.New("ACME order cleanup is already running")
	}
	workerContext, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	ca.orderCleanupCancel = cancel
	ca.orderCleanupDone = done
	ca.orderCleanupPauseRequest = make(chan struct{})
	group.Go(func() error {
		defer close(done)
		ca.runOrderV3CleanupJob(workerContext, store, interval)
		return nil
	})
	return nil
}

// pauseOrderV3Cleanup cancels the current pass and waits until it cannot use
// the old Authority. The worker stays attached to the original Run group.
// A timed-out pause can be cancelled by resumeOrderV3Cleanup while the old
// Authority is still intact.
func (ca *CA) pauseOrderV3Cleanup(ctx context.Context) error {
	if ca == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("invalid ACME maintenance pause")
	}
	ca.orderCleanupMu.Lock()
	if ca.orderCleanupDone == nil {
		ca.orderCleanupMu.Unlock()
		return nil
	}
	if ca.orderCleanupResume != nil {
		ca.orderCleanupMu.Unlock()
		return errors.New("ACME maintenance pause is already pending")
	}
	paused := make(chan struct{})
	resume := make(chan struct{})
	ca.orderCleanupPaused = paused
	ca.orderCleanupResume = resume
	cancelPass := ca.orderCleanupPassCancel
	done := ca.orderCleanupDone
	close(ca.orderCleanupPauseRequest)
	ca.orderCleanupMu.Unlock()
	if cancelPass != nil {
		cancelPass()
	}
	select {
	case <-paused:
		return nil
	case <-done:
		return errors.New("ACME maintenance worker stopped during pause")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (ca *CA) resumeOrderV3Cleanup() {
	if ca == nil {
		return
	}
	ca.orderCleanupMu.Lock()
	if ca.orderCleanupResume != nil {
		close(ca.orderCleanupResume)
		ca.orderCleanupPauseRequest = make(chan struct{})
	}
	ca.orderCleanupPaused = nil
	ca.orderCleanupResume = nil
	ca.orderCleanupMu.Unlock()
}

func (ca *CA) awaitOrderV3CleanupResume(ctx context.Context) bool {
	ca.orderCleanupMu.Lock()
	if ca.orderCleanupResume == nil {
		ca.orderCleanupMu.Unlock()
		return ctx.Err() == nil
	}
	paused := ca.orderCleanupPaused
	resume := ca.orderCleanupResume
	ca.orderCleanupPaused = nil
	close(paused)
	ca.orderCleanupMu.Unlock()
	select {
	case <-resume:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (ca *CA) beginOrderV3CleanupPass(ctx context.Context) (
	context.Context, context.CancelFunc, *authority.Authority, bool,
) {
	ca.orderCleanupMu.Lock()
	defer ca.orderCleanupMu.Unlock()
	if ca.orderCleanupResume != nil || ctx.Err() != nil {
		return nil, nil, nil, false
	}
	pass, cancel := context.WithTimeout(ctx, server.ServerShutdownTimeout)
	ca.orderCleanupPassCancel = cancel
	return pass, cancel, ca.auth, true
}

func (ca *CA) endOrderV3CleanupPass(cancel context.CancelFunc) {
	ca.orderCleanupMu.Lock()
	ca.orderCleanupPassCancel = nil
	ca.orderCleanupMu.Unlock()
	cancel()
}

// stopOrderV3Cleanup waits for the worker before authority storage closes.
// The existing listener shutdown supervision interval also bounds this wait.
func (ca *CA) stopOrderV3Cleanup() error {
	ca.orderCleanupMu.Lock()
	cancel := ca.orderCleanupCancel
	done := ca.orderCleanupDone
	ca.orderCleanupMu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	timer := time.NewTimer(server.ServerShutdownTimeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errors.New("ACME order cleanup did not stop before supervision timeout")
	}
}

// orderV3CleanupConfiguration applies the documented hourly default when no
// maintenance cadence was configured. Each pass caps rows examined.
func (ca *CA) orderV3CleanupConfiguration() (
	*acmeNoSQL.DB, time.Duration, error,
) {
	store, ok := ca.acmeDB.(*acmeNoSQL.DB)
	if !ok {
		return nil, 0, nil
	}
	active, err := store.ClassicOrderV3Active()
	if err != nil || !active {
		return nil, 0, err
	}
	if ca.config == nil {
		return nil, 0, errors.New("active ACME order v3 needs CA configuration")
	}
	effective := config.EffectiveACMEOrderLimits(ca.config.ACMEOrderLimits)
	interval := time.Duration(effective.CleanupIntervalSeconds) * time.Second
	if interval <= 0 {
		return nil, 0, errors.New("invalid ACME order cleanup interval")
	}
	return store, interval, nil
}

func (ca *CA) runOrderV3CleanupJob(ctx context.Context, store *acmeNoSQL.DB,
	interval time.Duration,
) {
	if store == nil || interval <= 0 {
		return
	}
	timer := time.NewTimer(orderV3CleanupDelay(interval, false))
	defer timer.Stop()
	failed := false
	slhRetryPage := false
	var slhDiagnosticCursor []byte
	for {
		ca.orderCleanupMu.Lock()
		pauseRequest := ca.orderCleanupPauseRequest
		ca.orderCleanupMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-pauseRequest:
			if !ca.awaitOrderV3CleanupResume(ctx) {
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(orderV3CleanupDelay(interval, false))
		case <-timer.C:
			pass, cancel, auth, started := ca.beginOrderV3CleanupPass(ctx)
			if !started {
				continue
			}
			_, detailErr := store.CleanupOrderV3OrphanDetails(
				pass, orderV3CleanupBatch)
			if pass.Err() == nil {
				_, orderErr := store.CleanupRetainedOrdersV3(
					pass, orderV3CleanupBatch)
				if orderErr != nil && detailErr == nil {
					detailErr = orderErr
				}
			}
			if pass.Err() == nil {
				if err := ca.reconcileSLHResultsPage(pass, store, auth,
					&slhRetryPage); err != nil && detailErr == nil {
					detailErr = err
				}
			}
			if pass.Err() == nil {
				next, err := store.CheckSLHProcessingIndexPage(pass,
					slhDiagnosticCursor, orderV3SLHRecoveryBatch)
				if err != nil {
					if detailErr == nil {
						detailErr = err
					}
				} else {
					slhDiagnosticCursor = next
				}
			}
			if pass.Err() != nil && detailErr == nil {
				detailErr = errors.New("ACME maintenance pass was interrupted")
			}
			ca.endOrderV3CleanupPass(cancel)
			if ctx.Err() != nil {
				return
			}
			if detailErr != nil {
				if !failed {
					log.Print("ACME order maintenance pass failed")
				}
				failed = true
			} else if failed {
				log.Print("ACME order cleanup resumed")
				failed = false
			}
			timer.Reset(orderV3CleanupDelay(interval, failed))
		}
	}
}

// reconcileSLHResultsPage consumes one bounded page of signed results. It
// never invokes a signer. A failed page is retried on the next pass once,
// then the cursor advances to avoid starving later orders. The failed order
// is revisited on the next full scan; a malformed page with no safe cursor
// needs offline repair rather than an invented skip.
func (ca *CA) reconcileSLHResultsPage(ctx context.Context,
	store *acmeNoSQL.DB, auth *authority.Authority,
	retryPage *bool,
) error {
	if auth == nil || retryPage == nil {
		return errors.New("SLH ACME recovery authority is unavailable")
	}
	priorCursor := ca.orderCleanupSLHCursor
	ids, next, err := store.ListSLHProcessingResultsPage(ctx,
		ca.orderCleanupSLHCursor, orderV3SLHRecoveryBatch)
	if err != nil {
		return err
	}
	var failed bool
	for _, orderID := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		result, err := store.GetSLHRecoveredResult(ctx, orderID)
		if err != nil {
			failed = true
			continue
		}
		if err := auth.ConfirmSLHACMEStored(ctx,
			authority.SLHACMERecovery{
				Serial:              result.Intent.Serial,
				ProvisionerID:       result.Intent.ProvisionerID,
				ChainDER:            result.ChainDER,
				CertificateDataJSON: result.CertificateDataJSON,
				CompletedAt:         result.CompletedAt,
			}); err != nil {
			failed = true
			continue
		}
		if _, err := store.CompleteSLHFinalization(ctx,
			result.Intent, result.Certificate); err != nil {
			failed = true
		}
	}
	if failed {
		if !*retryPage {
			*retryPage = true
			ca.orderCleanupSLHCursor = priorCursor
		} else {
			*retryPage = false
			ca.orderCleanupSLHCursor = next
		}
		return errors.New("one or more SLH ACME results need reconciliation")
	}
	*retryPage = false
	ca.orderCleanupSLHCursor = next
	return nil
}

// Each process draws independent non-secret jitter from math/rand/v2. The
// failure delay is capped at twice the configured interval, and jitter is
// capped at one quarter of it. Neither case runs more often than configured.
func orderV3CleanupDelay(interval time.Duration, failed bool) time.Duration {
	const maxDuration = time.Duration(1<<63 - 1)
	delay := interval
	if failed {
		if interval > maxDuration/2 {
			delay = maxDuration
		} else {
			delay = 2 * interval
		}
	}
	jitterLimit := interval / 4
	if jitterLimit > maxDuration-delay {
		jitterLimit = maxDuration - delay
	}
	if jitterLimit <= 0 {
		return delay
	}
	return delay + time.Duration(rand.Int64N(int64(jitterLimit)+1))
}
