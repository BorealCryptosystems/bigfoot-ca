// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

type mtcFamilyServices struct {
	checkpoint *mtcFamilyCheckpoint
	completion *mtcFamilyCompletion
	landmarks  *landmark.Manager
}

// attachMTCFamily borrows the authority owner and owns only the independent
// view handle. It prepares services before exposing an issuance gate. The CA's
// ordinary run/stop lifecycle supervises every loop and drains it before close.
func (ca *CA) attachMTCFamily(ctx context.Context, database acme.DB,
	options mtcOptions, owner *authoritydb.DB,
) (acme.MTCOrderIssuer, error) {
	if owner == nil {
		return nil, errors.New("MTC family requires an admitted local authority store")
	}
	if options.Lifecycle != nil {
		if _, ok := options.Lifecycle.trustSource.(mtcLifecycleGeneration); !ok {
			return nil, errors.New("MTC family lifecycle requires an explicit trust generation")
		}
	}
	family, views, err := openMTCLocalFamilyRuntime(ctx, ca.config, database, options, owner)
	if err != nil {
		return nil, fmt.Errorf("open MTC family runtime: %w", err)
	}
	loops := &mtcFamilyServices{
		checkpoint: &mtcFamilyCheckpoint{family: family},
	}
	var validationState io.Closer
	closeOnError := func(cause error) (acme.MTCOrderIssuer, error) {
		var validationError error
		if validationState != nil {
			validationError = validationState.Close()
		}
		return nil, errors.Join(cause, validationError, loops.close(), views.Shutdown())
	}
	if options.Lifecycle != nil {
		limiter, ok := database.(interface{ SetMTCLifecycleReplayLimit(int) error })
		if !ok {
			return closeOnError(errors.New("ACME database cannot bound MTC lifecycle replay state"))
		}
		if err := limiter.SetMTCLifecycleReplayLimit(options.Lifecycle.maxReplayRecords); err != nil {
			return closeOnError(err)
		}
		lifecycle := *options.Lifecycle
		if lifecycle.readCRL == nil {
			lifecycle.readCRL = ca.readMTCLifecycleCRL
		}
		family.lifecycle, validationState, err = openMTCLifecycleValidator(ctx, options.Runtime.Trust, lifecycle)
		if err != nil {
			return closeOnError(err)
		}
	}
	gate, err := newMTCFamilyOrderGate(ctx, ca.auth, family)
	if err != nil {
		return closeOnError(err)
	}
	loops.completion, err = newMTCFamilyCompletion(family, database, ca.auth, options.CompletionPageSize)
	if err != nil {
		return closeOnError(err)
	}
	loops.landmarks, err = landmark.NewFamily(family.family, ledger.FamilyLandmarkOptions{
		Cadence:        options.Runtime.LandmarkCadence,
		MaxLifetime:    options.Runtime.MaxLifetime,
		MaxScanEntries: options.Runtime.MaxEntries,
		MaxActive:      ca.config.MTC.MaxActiveLandmarks,
	})
	if err != nil {
		return closeOnError(err)
	}
	_, checkpointError := loops.checkpoint.Step(ctx)
	if ctx.Err() != nil {
		return closeOnError(errors.Join(ctx.Err(), checkpointError))
	}
	if checkpointError != nil {
		log.Printf("MTC family startup checkpoint unavailable; opening historical reads only: %v", checkpointError)
	}
	if len(options.CACertificateDER) != 0 {
		selected, _, err := family.current(ctx)
		if err != nil {
			return closeOnError(err)
		}
		if err := errors.Join(selected.Issuer.ValidateCRLIssuer(options.CACertificateDER), selected.Close()); err != nil {
			return closeOnError(fmt.Errorf("MTC CRL issuer: %w", err))
		}
	}
	services := &mtcServices{
		family:             family,
		validationState:    validationState,
		familyLoops:        loops,
		participant:        family.participant,
		viewStore:          views,
		gate:               gate,
		options:            options,
		checkpointVerified: checkpointError == nil,
	}
	if ca.config.CRL.IsEnabled() {
		if services.checkpointVerified {
			if err := ca.generateMTCFamilyCRL(ctx, family); err != nil {
				return closeOnError(fmt.Errorf("initial MTC CRL: %w", err))
			}
		}
		services.crlInterval = ca.config.CRL.TickerDuration()
		services.crlRefresh = func(ctx context.Context) error {
			if !gate.maintenanceAvailable() {
				return errMTCUnavailable
			}
			return ca.generateMTCFamilyCRL(ctx, family)
		}
	}
	if options.Distribution != nil {
		ca.mtcDistributionSrv, err = newMTCFamilyDistributionServer(ctx, family, *options.Distribution)
		if err != nil {
			return closeOnError(err)
		}
	}
	if options.Public != nil {
		listener, public, err := newMTCFamilyPublicDistributionServer(ctx, family, *options.Public, ca.auth)
		if err != nil {
			return closeOnError(err)
		}
		ca.mtcPublicSrv = listener
		services.publicPromote = public.Promote
		services.publicInterval = options.Public.promotionInterval
		if family.ldp != nil {
			services.publicInterval = min(services.publicInterval, max(time.Second, options.Public.checkpointAge/2))
		}
	}
	ca.mtc = services
	return gate, nil
}

func (ca *CA) generateMTCFamilyCRL(ctx context.Context, family *mtcFamilyRuntime) error {
	selected, options, err := family.current(ctx)
	if err != nil {
		return err
	}
	err = ca.auth.GenerateMTCCRL(ctx, selected.Issuer, options.CACertificateDER, time.Now().UTC())
	return errors.Join(err, selected.Close())
}

func (s *mtcServices) checkpointStep(ctx context.Context) (bool, error) {
	if s.familyLoops != nil {
		return s.familyLoops.checkpoint.Step(ctx)
	}
	return s.runtime.Worker.Step(ctx)
}

func (s *mtcServices) runCheckpoints(ctx context.Context) error {
	if s.familyLoops != nil {
		return s.familyLoops.checkpoint.Run(ctx, s.options.WorkerInterval, s.options.MaxRetries)
	}
	return s.runtime.Worker.Run(ctx, s.options.WorkerInterval, s.options.MaxRetries)
}

func (s *mtcServices) runLandmarks(ctx context.Context) error {
	if s.familyLoops != nil {
		return s.familyLoops.landmarks.Run(ctx, s.options.LandmarkInterval, s.options.MaxRetries)
	}
	return s.runtime.Landmark.Run(ctx, s.options.LandmarkInterval, s.options.MaxRetries)
}

func (s *mtcServices) runCompletions(ctx context.Context) error {
	if s.familyLoops != nil {
		return s.familyLoops.completion.Run(ctx, s.options.CompletionInterval, s.options.MaxRetries)
	}
	return s.completion.Run(ctx, s.options.CompletionInterval, s.options.MaxRetries)
}

func (s *mtcFamilyServices) close() error {
	if s == nil {
		return nil
	}
	return errors.Join(s.checkpoint.Close(), s.completion.Close())
}
