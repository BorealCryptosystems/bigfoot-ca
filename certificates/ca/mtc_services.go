// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

var errMTCServices = errors.New("mtc services: invalid configuration or state")
var errMTCUnavailable = errors.New("mtc services: issuance is unavailable")

// mtcOptions attaches an MTC authority to an explicitly selected ACME provisioner.
// The caller supplies the already configured signer and authenticated guard
// and mirror clients; no key or external service is created implicitly.
type mtcOptions struct {
	Runtime                   mtcruntime.Options
	ProvisionerID             string
	MaxOutstanding            int
	CompletionPageSize        int
	GroupPatterns             [][]byte
	CACertificateDER          []byte
	CertificateValidityMonths int
	IssuerExpiry              time.Time
	LandmarkRetry             time.Duration
	WorkerInterval            time.Duration
	LandmarkInterval          time.Duration
	CompletionInterval        time.Duration
	MaxRetries                int
	MaxPayloadBytes           int
	Distribution              *mtcDistributionOptions
	Public                    *mtcPublicDistributionOptions
	Lifecycle                 *mtcLifecycleOptions
}

func withMTC(configuration mtcOptions) Option {
	return func(o *options) {
		o.mtc = &configuration
	}
}

type mtcServices struct {
	family             *mtcFamilyRuntime
	familyLoops        *mtcFamilyServices
	runtime            *mtcruntime.Runtime
	participant        *mtcRegistryParticipant
	viewStore          *authoritydb.DB
	completion         *acme.MTCCompletionService
	gate               *mtcIssuerGate
	options            mtcOptions
	validationState    io.Closer
	crlRefresh         func(context.Context) error
	crlInterval        time.Duration
	publicDistribution *transport.PublicDistribution
	publicPromote      func(context.Context) error
	publicRestore      func(context.Context) (bool, error)
	publicInterval     time.Duration
	health             func() error
	sqlFenced          bool
	checkpointVerified bool
	mu                 sync.Mutex
	cancel             context.CancelFunc
	done               chan struct{}
	stopped            bool
	failure            error
}

func (ca *CA) attachMTC(ctx context.Context, database acme.DB,
	options mtcOptions,
) (acme.MTCOrderIssuer, error) {
	var sqlStore *authoritydb.DB
	var localStore *authoritydb.DB
	if store, ok := ca.opts.database.(*authoritydb.DB); ok {
		if store.SQLSchemaValidationOnly() {
			sqlStore = store
		} else {
			localStore = store
		}
	}
	if ca.config != nil && isSQLAuthorityStore(ca.config.DB) &&
		sqlStore == nil {
		return nil, errors.New("MTC SQL requires a fenced authority store")
	}
	if ca.config != nil && !isSQLAuthorityStore(ca.config.DB) &&
		localStore == nil {
		return nil, errors.New("MTC local role requires a nosql authority store")
	}
	if ctx == nil || ctx.Err() != nil || database == nil ||
		options.ProvisionerID == "" || options.MaxOutstanding <= 0 ||
		options.CompletionPageSize <= 0 || options.LandmarkRetry < time.Second ||
		options.WorkerInterval < time.Second ||
		options.LandmarkInterval < time.Second ||
		options.CompletionInterval < time.Second || options.MaxRetries < 0 ||
		ca.config.CRL.IsEnabled() &&
			len(options.CACertificateDER) == 0 {
		return nil, errMTCServices
	}
	if ca.config.CRL.IsEnabled() {
		if duration := ca.config.CRL.CacheDuration; duration == nil || duration.Duration <= 0 {
			ca.config.CRL.CacheDuration = config.DefaultCRLCacheDuration
		}
		if ca.config.CRL.TickerDuration() <= 0 {
			return nil, fmt.Errorf("%w: MTC CRL renewal period is invalid", errMTCServices)
		}
	}
	selected, err := ca.auth.LoadProvisionerByID(options.ProvisionerID)
	if err != nil || selected == nil ||
		selected.GetType() != provisioner.TypeACME {
		return nil, errMTCServices
	}
	if ca.config.MTC != nil && ca.config.MTC.LastLogNumber != 0 {
		owner := localStore
		if sqlStore != nil {
			owner = sqlStore
		}
		return ca.attachMTCFamily(ctx, database, options, owner)
	}
	var opened *mtcruntime.Runtime
	var viewStore *authoritydb.DB
	var domains MTCSQLDomainIDs
	if sqlStore != nil {
		roleWire, readErr := sqlStore.GetBounded(authorityRoleTable,
			authorityRoleKey, 4096)
		if readErr != nil {
			return nil, errors.New("MTC SQL authority role is unavailable")
		}
		domains, err = decodeMTCSQLDomainIDs(roleWire,
			options.Lifecycle != nil)
		if err != nil {
			return nil, err
		}
		if err := preflightMTCSQLDomains(ctx, ca.config, domains); err != nil {
			return nil, err
		}
		opened, viewStore, err = ca.openMTCSQLRuntime(ctx,
			database, options, sqlStore, domains.View, roleWire)
	} else {
		opened, viewStore, err = ca.openMTCLocalRuntime(ctx,
			database, options, localStore)
	}
	if err != nil {
		return nil, fmt.Errorf("open MTC runtime: %w", err)
	}
	var validationState io.Closer
	closeOnError := func(source error) (acme.MTCOrderIssuer, error) {
		var validationError error
		if validationState != nil {
			validationError = validationState.Close()
		}
		runtimeError := opened.Close()
		var viewError error
		if viewStore != nil {
			viewError = viewStore.Shutdown()
		}
		return nil, errors.Join(source, validationError, runtimeError, viewError)
	}
	checkpointVerified := true
	if sqlStore == nil {
		_, checkpointError := opened.Worker.Step(ctx)
		checkpointVerified = checkpointError == nil
		if ctx.Err() != nil {
			return closeOnError(ctx.Err())
		}
		if checkpointError != nil {
			log.Printf("MTC startup checkpoint unavailable; opening historical reads only: %v", checkpointError)
		}
	}
	participant, err := ca.newMTCRegistryParticipant(opened, options)
	if err != nil {
		return closeOnError(err)
	}
	var health func() error
	var confirmed func() (checkpoint.State, bool, error)
	if sqlStore != nil {
		health = sqlStore.MTCSQLContinuityHealth
		confirmed = func() (checkpoint.State, bool, error) {
			record, found, err := sqlStore.ReadMTCSQLConfirmedCheckpoint(
				authorityRoleTable)
			if err != nil || !found {
				return checkpoint.State{}, found, err
			}
			return checkpoint.State{
				Origin: record.Origin, Size: record.Size, Root: record.Root,
			}, true, nil
		}
	}
	if len(options.CACertificateDER) != 0 {
		if err := opened.Issuer.ValidateCRLIssuer(options.CACertificateDER); err != nil {
			return closeOnError(fmt.Errorf("MTC CRL issuer: %w", err))
		}
	}
	if options.Lifecycle != nil {
		limiter, ok := database.(interface {
			SetMTCLifecycleReplayLimit(int) error
		})
		if !ok {
			return closeOnError(errors.New("ACME database cannot bound MTC lifecycle replay state"))
		}
		if err := limiter.SetMTCLifecycleReplayLimit(
			options.Lifecycle.maxReplayRecords); err != nil {
			return closeOnError(err)
		}
	}
	adapter, err := authority.NewACMEMTCIssuerWithCRL(ca.auth, opened.Issuer,
		options.ProvisionerID, options.MaxOutstanding,
		options.GroupPatterns, options.LandmarkRetry,
		options.CACertificateDER)
	if err != nil {
		return closeOnError(err)
	}
	if ca.config.CRL.IsEnabled() && checkpointVerified {
		if err := ca.auth.GenerateMTCCRL(ctx, opened.Issuer,
			options.CACertificateDER, time.Now().UTC()); err != nil {
			return closeOnError(fmt.Errorf("initial MTC CRL: %w", err))
		}
	}
	completion, err := acme.NewMTCCompletionService(database, ca.auth,
		opened.Issuer, options.CompletionPageSize)
	if err != nil {
		return closeOnError(err)
	}
	if options.Distribution != nil {
		ca.mtcDistributionSrv, err = newMTCDistributionServerWithCheckpoint(
			opened, options.Runtime, *options.Distribution, confirmed, health)
		if err != nil {
			return closeOnError(err)
		}
	}
	var publicDistribution *transport.PublicDistribution
	if options.Public != nil {
		if sqlStore != nil {
			ca.mtcPublicSrv, publicDistribution, err =
				newMTCPublicDistributionServerFenced(opened,
					options.Runtime, *options.Public, ca.auth, health)
		} else {
			ca.mtcPublicSrv, publicDistribution, err =
				newMTCPublicDistributionServer(opened, options.Runtime,
					*options.Public, ca.auth, health)
		}
		if err != nil {
			return closeOnError(err)
		}
		if sqlStore != nil {
			publicDistribution.Source.ConfirmedCheckpoint = confirmed
		}
	}
	var validator mtcLifecycleValidator
	if options.Lifecycle != nil {
		var excludedTargets [][]byte
		if sqlStore != nil {
			authorityTarget, targetErr :=
				sqlStore.SQLMigrationTargetIdentity(ctx)
			if targetErr != nil || len(authorityTarget) == 0 {
				return closeOnError(errors.New("MTC authority target is unavailable"))
			}
			viewTarget, targetErr :=
				viewStore.SQLMigrationTargetIdentity(ctx)
			if targetErr != nil || len(viewTarget) == 0 ||
				bytes.Equal(authorityTarget, viewTarget) {
				return closeOnError(errors.New("MTC view target is not independent"))
			}
			excludedTargets = [][]byte{authorityTarget, viewTarget}
		}
		lifecycleOptions := *options.Lifecycle
		if lifecycleOptions.readCRL == nil {
			lifecycleOptions.readCRL = ca.readMTCLifecycleCRL
		}
		if sqlStore != nil {
			lifecycleOptions.stateDomainID = domains.State
			lifecycleOptions.anchorDomainID = domains.Anchor
		}
		validator, validationState, err = openMTCLifecycleValidator(
			ctx, options.Runtime.Trust, lifecycleOptions,
			excludedTargets...)
		if err != nil {
			return closeOnError(err)
		}
	}
	ca.mtc = &mtcServices{
		runtime: opened, viewStore: viewStore,
		participant: participant,
		completion:  completion, options: options,
		gate: &mtcIssuerGate{
			issuer: adapter, validator: validator, health: health,
			issuerDER:      bytes.Clone(options.CACertificateDER),
			validityMonths: options.CertificateValidityMonths,
			issuerExpiry:   options.IssuerExpiry,
		},
		validationState:    validationState,
		publicDistribution: publicDistribution,
		health:             health,
		sqlFenced:          sqlStore != nil,
		checkpointVerified: checkpointVerified,
	}
	if sqlStore != nil && publicDistribution != nil {
		ca.mtc.publicRestore = func(ctx context.Context) (bool, error) {
			return restoreMTCSQLPublic(ctx, sqlStore, publicDistribution)
		}
		ca.mtc.publicPromote = func(ctx context.Context) error {
			return promoteMTCSQLPublic(ctx, sqlStore, publicDistribution, opened.Worker)
		}
	}
	if options.Public != nil {
		ca.mtc.publicInterval = options.Public.promotionInterval
		if publicDistribution != nil && publicDistribution.LDPEnabled && options.Public.ldpCheckpointInterval > 0 {
			ca.mtc.publicInterval = min(ca.mtc.publicInterval, options.Public.ldpCheckpointInterval)
		}
	}
	if ca.config.CRL.IsEnabled() {
		ca.mtc.crlInterval = ca.config.CRL.TickerDuration()
		ca.mtc.crlRefresh = func(ctx context.Context) error {
			if !ca.mtc.gate.maintenanceAvailable() {
				return errMTCUnavailable
			}
			return ca.auth.GenerateMTCCRL(ctx, opened.Issuer,
				options.CACertificateDER, time.Now().UTC())
		}
	}
	if err := ca.attachMTCGenerationUpdate(validator); err != nil {
		return closeOnError(err)
	}
	return ca.mtc.gate, nil
}

// mtcIssuerGate prevents a request from appending to the log when its
// checkpoint, landmark or completion service has stopped. It is opened only
// while the CA supervises all three services.
type mtcIssuerGate struct {
	parent         *mtcIssuerGate
	family         *mtcFamilyOrderSource
	issuer         *authority.ACMEMTCIssuer
	issuerDER      []byte
	validityMonths int
	issuerExpiry   time.Time
	validator      mtcLifecycleValidator
	health         func() error
	active         atomic.Bool
	maintenance    atomic.Bool
	service        atomic.Pointer[mtcGateContext]
}

type mtcGateContext struct {
	ctx context.Context
}

func (g *mtcIssuerGate) available() bool {
	if g != nil && g.parent != nil {
		return g.parent.available()
	}
	return g != nil && g.active.Load() && g.readable()
}

// Mutation of revocation state needs a checked checkpoint in this process.
// A cold start without that check can expose only historical public results.
func (g *mtcIssuerGate) maintenanceAvailable() bool {
	if g != nil && g.parent != nil {
		return g.parent.maintenanceAvailable()
	}
	return g != nil && g.maintenance.Load() && g.readable()
}

// Read access follows the lifetime of the stores, independently of issuance.
func (g *mtcIssuerGate) readable() bool {
	if g != nil && g.parent != nil {
		return g.parent.readable()
	}
	if g == nil {
		return false
	}
	service := g.service.Load()
	if service == nil || service.ctx.Err() != nil {
		return false
	}
	return g.health == nil || g.health() == nil
}

func (g *mtcIssuerGate) Origin() string { return g.issuer.Origin() }

func (g *mtcIssuerGate) ProvisionerID() string { return g.issuer.ProvisionerID() }

func (g *mtcIssuerGate) MTCLifecycleProofPolicy() (
	acme.MTCLifecycleProofPolicy, bool,
) {
	if g == nil || g.validator == nil || !g.available() {
		return acme.MTCLifecycleProofPolicy{}, false
	}
	_, options := g.validator.parameters()
	return acme.MTCLifecycleProofPolicy{
		MaxTokenBytes:  options.maxProofBytes,
		MaxHeaderBytes: options.maxHeaderBytes,
		MaxLifetime:    options.maxProofAge,
		ClockSkew:      options.proofClockSkew,
	}, true
}

func (g *mtcIssuerGate) MTCLifecycleIdentity() ([]byte, uint16) {
	if g == nil || g.validator == nil || !g.available() {
		return nil, 0
	}
	trust, _ := g.validator.parameters()
	return append([]byte(nil), trust.CAID...), trust.LogNumber
}

func (g *mtcIssuerGate) VerifyMTCLifecyclePrevious(ctx context.Context,
	der []byte,
) (*x509.Certificate, error) {
	if g == nil || g.validator == nil || !g.available() {
		return nil, errMTCUnavailable
	}
	return g.validator.VerifyPrevious(ctx, der)
}

// MTCCalendarValidity exposes the configured term and the validated issuer limit.
func (g *mtcIssuerGate) MTCCalendarValidity() (int, time.Time) {
	return g.validityMonths, g.issuerExpiry
}

// MTCIssuerDER returns only the configured certificate validated against
// this log at startup. The runtime can use direct-key trust internally.
func (g *mtcIssuerGate) MTCIssuerDER() []byte {
	return bytes.Clone(g.issuerDER)
}

func (g *mtcIssuerGate) CertificatePropertiesPEM() []byte {
	if !g.readable() {
		return nil
	}
	return g.issuer.CertificatePropertiesPEM()
}

func (g *mtcIssuerGate) LandmarkRetryAfter() time.Duration {
	return g.issuer.LandmarkRetryAfter()
}

func (g *mtcIssuerGate) CompleteLandmarkRelative(ctx context.Context,
	requestID [32]byte,
) ([]byte, []byte, error) {
	if !g.readable() {
		return nil, nil, errMTCUnavailable
	}
	return g.issuer.CompleteLandmarkRelative(ctx, requestID)
}

func (g *mtcIssuerGate) BindMTCOrder(ctx context.Context, orderID,
	accountID string, requestID, csrHash [32]byte,
) error {
	if !g.available() {
		return errMTCUnavailable
	}
	return g.issuer.BindMTCOrder(ctx, orderID, accountID, requestID, csrHash)
}

func (g *mtcIssuerGate) SubmitACMEMTCWithContext(ctx context.Context,
	requestID [32]byte, provisionerID string,
	csr *x509.CertificateRequest, options provisioner.SignOptions,
	extra ...provisioner.SignOption,
) (uint64, error) {
	if !g.available() {
		return 0, errMTCUnavailable
	}
	return g.issuer.SubmitACMEMTCWithContext(ctx, requestID,
		provisionerID, csr, options, extra...)
}

func (g *mtcIssuerGate) RevokeMTC(ctx context.Context,
	options *authority.RevokeOptions,
) error {
	if !g.maintenanceAvailable() {
		return errMTCUnavailable
	}
	return g.issuer.RevokeMTC(ctx, options)
}

func (s *mtcServices) run(parent context.Context) error {
	if parent == nil {
		return errMTCServices
	}
	if parent.Err() != nil {
		return nil
	}
	if s.health != nil {
		if err := s.health(); err != nil {
			return fmt.Errorf("MTC SQL continuity before service: %w", err)
		}
	}
	if s.sqlFenced && s.familyLoops == nil {
		ready, err := s.runtime.Worker.ReconcileFenced(parent)
		if err != nil {
			return fmt.Errorf("MTC SQL startup reconciliation: %w", err)
		}
		if !ready {
			if _, err := s.runtime.Worker.StepFenced(parent); err != nil {
				return fmt.Errorf("MTC SQL checkpoint recovery: %w", err)
			}
			ready, err = s.runtime.Worker.ReconcileFenced(parent)
			if err != nil || !ready {
				return fmt.Errorf("MTC SQL checkpoint remains unresolved: %w",
					errors.Join(err, errMTCUnavailable))
			}
		}
		if s.publicRestore != nil {
			if _, err := s.publicRestore(parent); err != nil {
				return fmt.Errorf("MTC SQL public snapshot restoration: %w", err)
			}
		}
		if s.publicPromote != nil {
			if err := s.publicPromote(parent); err != nil {
				return fmt.Errorf("MTC SQL public checkpoint promotion: %w", err)
			}
		}
	}
	s.mu.Lock()
	if s.stopped || s.done != nil {
		s.mu.Unlock()
		return errMTCServices
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.done = make(chan struct{})
	done := s.done
	s.gate.service.Store(&mtcGateContext{ctx: ctx})
	s.gate.active.Store(false)
	s.mu.Unlock()
	defer func() {
		s.gate.active.Store(false)
		s.gate.maintenance.Store(false)
		s.gate.service.Store(nil)
		cancel()
		close(done)
	}()

	s.gate.maintenance.Store(s.checkpointVerified)
	issuanceReady := true
	if !s.sqlFenced || s.familyLoops != nil {
		if _, err := s.checkpointStep(ctx); err != nil {
			issuanceReady = false
			if failure := s.serviceResult("checkpoint startup", ctx, err); failure != nil {
				log.Printf("MTC issuance did not start; historical reads remain available: %v", failure)
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	if issuanceReady {
		s.gate.maintenance.Store(true)
		if !s.checkpointVerified && s.crlRefresh != nil {
			if err := s.crlRefresh(ctx); err != nil {
				issuanceReady = false
				if failure := s.serviceResult("initial CRL", ctx, err); failure != nil {
					log.Printf("MTC initial CRL unavailable: %v", failure)
				}
			}
		}
	}
	s.gate.active.Store(issuanceReady)

	group, groupContext := errgroup.WithContext(ctx)
	writerParent, stopWriters := context.WithCancel(groupContext)
	defer stopWriters()
	writers, writerContext := errgroup.WithContext(writerParent)
	if issuanceReady {
		if s.health != nil {
			writers.Go(func() error {
				ticker := time.NewTicker(s.options.WorkerInterval)
				defer ticker.Stop()
				for {
					select {
					case <-writerContext.Done():
						return nil
					case <-ticker.C:
						if err := s.health(); err != nil {
							return s.serviceResult("SQL continuity", writerContext, err)
						}
					}
				}
			})
		}
		writers.Go(func() error {
			return s.serviceResult("checkpoint worker", writerContext,
				s.runCheckpoints(writerContext))
		})
		writers.Go(func() error {
			return s.serviceResult("landmark manager", writerContext,
				s.runLandmarks(writerContext))
		})
		writers.Go(func() error {
			return s.serviceResult("ACME completion", writerContext,
				s.runCompletions(writerContext))
		})
	}
	group.Go(func() error {
		if err := writers.Wait(); err != nil && groupContext.Err() == nil {
			// The failure is retained by serviceResult. Do not close the
			// read listeners or independent CRL and public-proof services.
			log.Printf("MTC issuance stopped; historical reads remain available: %v", err)
		}
		return nil
	})
	group.Go(func() error {
		<-groupContext.Done()
		return nil
	})
	if s.crlRefresh != nil && s.gate.maintenance.Load() {
		group.Go(func() error {
			ticker := time.NewTicker(s.crlInterval)
			defer ticker.Stop()
			for {
				select {
				case <-groupContext.Done():
					return nil
				case <-ticker.C:
					if err := s.crlRefresh(groupContext); err != nil {
						if failure := s.serviceResult("CRL renewal", groupContext, err); failure != nil {
							log.Printf("MTC CRL renewal stopped: %v", failure)
						}
						stopWriters()
						return nil
					}
				}
			}
		})
	}
	if s.publicDistribution != nil || s.publicPromote != nil {
		group.Go(func() error {
			interval := s.publicInterval
			if s.publicDistribution != nil && s.publicDistribution.LDPEnabled {
				// Do not wait a full freshness window when an operator configured a slow poll.
				interval = min(interval, max(time.Second, s.publicDistribution.MaxCheckpointAge/2))
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				promote := s.publicPromote
				if promote == nil {
					promote = s.publicDistribution.Promote
				}
				if err := promote(groupContext); err != nil &&
					groupContext.Err() == nil {
					// The last fresh generation remains available; stale reads
					// fail closed at the public handler.
					log.Printf("public MTC checkpoint promotion failed: %v", err)
				}
				select {
				case <-groupContext.Done():
					return nil
				case <-ticker.C:
				}
			}
		})
	}
	err := group.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		return errors.New("MTC service stopped without cancellation")
	}
	return err
}

// MTCServiceError reports the first stopped MTC background service, without
// changing its diagnostic or restarting it. Nil is not a readiness assertion.
// Read operations still enforce their own trust, freshness and store checks.
func (ca *CA) MTCServiceError() error {
	if ca == nil || ca.mtc == nil {
		return nil
	}
	ca.mtc.mu.Lock()
	defer ca.mtc.mu.Unlock()
	return ca.mtc.failure
}

func (s *mtcServices) serviceResult(name string, ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return nil
	}
	s.gate.active.Store(false)
	if err == nil {
		err = errors.New("service stopped without cancellation")
	}
	if !errors.Is(err, transport.ErrRemote) {
		// A structural or integrity failure cannot authorize new CRLs or
		// revocation writes. Previously verified public results stay readable.
		s.gate.maintenance.Store(false)
	}
	failure := fmt.Errorf("MTC %s: %w", name, err)
	s.mu.Lock()
	if s.failure == nil {
		s.failure = failure
	}
	s.mu.Unlock()
	return failure
}

func (s *mtcServices) stop() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		s.gate.active.Store(false)
		cancel()
	}
	if done != nil {
		<-done
	}
	if s.options.Lifecycle != nil && s.options.Lifecycle.client.RPC != nil {
		s.options.Lifecycle.client.RPC.CloseIdleConnections()
	}
	var validationError, viewError error
	if s.validationState != nil {
		validationError = s.validationState.Close()
	}
	runtimeError := errors.Join(s.runtime.Close(), s.familyLoops.close())
	if s.viewStore != nil {
		viewError = s.viewStore.Shutdown()
	}
	return errors.Join(validationError, runtimeError, viewError)
}
