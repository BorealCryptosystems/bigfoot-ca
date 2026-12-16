// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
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
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

var errMTCServices = errors.New("mtc services: invalid configuration or state")
var errMTCUnavailable = errors.New("mtc services: issuance is unavailable")

// mtcOptions attaches one MTC log to an explicitly selected ACME provisioner.
// The caller supplies the already configured signer and authenticated guard
// and mirror clients; no key or external service is created implicitly.
type mtcOptions struct {
	Runtime            mtcruntime.Options
	ProvisionerID      string
	MaxOutstanding     int
	CompletionPageSize int
	GroupPatterns      [][]byte
	CACertificateDER   []byte
	LandmarkRetry      time.Duration
	WorkerInterval     time.Duration
	LandmarkInterval   time.Duration
	CompletionInterval time.Duration
	MaxRetries         int
	Distribution       *mtcDistributionOptions
	Public             *mtcPublicDistributionOptions
	Lifecycle          *mtcLifecycleOptions
}

func withMTC(configuration mtcOptions) Option {
	return func(o *options) {
		o.mtc = &configuration
	}
}

type mtcServices struct {
	runtime            *mtcruntime.Runtime
	completion         *acme.MTCCompletionService
	gate               *mtcIssuerGate
	options            mtcOptions
	validationState    *truststate.Store
	crlRefresh         func(context.Context) error
	crlInterval        time.Duration
	publicDistribution *transport.PublicDistribution
	publicInterval     time.Duration
	health             func() error
	mu                 sync.Mutex
	cancel             context.CancelFunc
	done               chan struct{}
	stopped            bool
}

func (ca *CA) attachMTC(ctx context.Context, database acme.DB,
	options mtcOptions,
) (acme.MTCOrderIssuer, error) {
	var sqlStore *authoritydb.DB
	if store, ok := ca.opts.database.(*authoritydb.DB); ok &&
		store.SQLSchemaValidationOnly() {
		sqlStore = store
	}
	if sqlStore != nil {
		return nil, errors.New("MTC SQL continuity requires PostgreSQL and MySQL qualification")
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
	opened, err := mtcruntime.Open(ctx, options.Runtime)
	if err != nil {
		return nil, fmt.Errorf("open MTC runtime: %w", err)
	}
	closeOnError := func(source error) (acme.MTCOrderIssuer, error) {
		return nil, errors.Join(source, opened.Close())
	}
	var health func() error
	if sqlStore != nil {
		if err := sqlStore.EnableSQLMTCContinuity(opened.Journal,
			authorityRoleTable, authoritySQLContinuityKey); err != nil {
			return closeOnError(fmt.Errorf("MTC SQL continuity: %w", err))
		}
		health = sqlStore.MTCSQLContinuityHealth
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
	if ca.config.CRL.IsEnabled() {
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
		ca.mtcDistributionSrv, err = newMTCDistributionServer(opened,
			options.Runtime, *options.Distribution, health)
		if err != nil {
			return closeOnError(err)
		}
	}
	var publicDistribution *transport.PublicDistribution
	if options.Public != nil {
		ca.mtcPublicSrv, publicDistribution, err =
			newMTCPublicDistributionServer(opened, options.Runtime,
				*options.Public, ca.auth, health)
		if err != nil {
			return closeOnError(err)
		}
	}
	var validator *mtcLifecycleValidator
	var validationState *truststate.Store
	if options.Lifecycle != nil {
		validator, validationState, err = openMTCLifecycleValidator(
			options.Runtime.Trust, *options.Lifecycle)
		if err != nil {
			return closeOnError(err)
		}
	}
	ca.mtc = &mtcServices{
		runtime: opened, completion: completion, options: options,
		gate:               &mtcIssuerGate{issuer: adapter, validator: validator, health: health},
		validationState:    validationState,
		publicDistribution: publicDistribution,
		health:             health,
	}
	if options.Public != nil {
		ca.mtc.publicInterval = options.Public.promotionInterval
	}
	if ca.config.CRL.IsEnabled() {
		ca.mtc.crlInterval = ca.config.CRL.TickerDuration()
		ca.mtc.crlRefresh = func(ctx context.Context) error {
			return ca.auth.GenerateMTCCRL(ctx, opened.Issuer,
				options.CACertificateDER, time.Now().UTC())
		}
	}
	return ca.mtc.gate, nil
}

// mtcIssuerGate prevents a request from appending to the log when its
// checkpoint, landmark or completion service has stopped. It is opened only
// while the CA supervises all three services.
type mtcIssuerGate struct {
	issuer    *authority.ACMEMTCIssuer
	validator *mtcLifecycleValidator
	health    func() error
	active    atomic.Bool
}

func (g *mtcIssuerGate) available() bool {
	if g == nil || !g.active.Load() {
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
	options := g.validator.options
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
	return append([]byte(nil), g.validator.trust.CAID...),
		g.validator.trust.LogNumber
}

func (g *mtcIssuerGate) VerifyMTCLifecyclePrevious(ctx context.Context,
	der []byte,
) (*x509.Certificate, error) {
	if g == nil || g.validator == nil || !g.available() {
		return nil, errMTCUnavailable
	}
	return g.validator.VerifyPrevious(ctx, der)
}

func (g *mtcIssuerGate) CertificatePropertiesPEM() []byte {
	if !g.available() {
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
	if !g.available() {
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
	if !g.available() {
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
	s.mu.Lock()
	if s.stopped || s.done != nil {
		s.mu.Unlock()
		return errMTCServices
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.done = make(chan struct{})
	done := s.done
	s.gate.active.Store(true)
	s.mu.Unlock()
	defer s.gate.active.Store(false)
	defer cancel()
	defer close(done)

	group, groupContext := errgroup.WithContext(ctx)
	if s.health != nil {
		group.Go(func() error {
			ticker := time.NewTicker(s.options.WorkerInterval)
			defer ticker.Stop()
			for {
				select {
				case <-groupContext.Done():
					return nil
				case <-ticker.C:
					if err := s.health(); err != nil {
						return s.serviceResult("SQL continuity", groupContext, err)
					}
				}
			}
		})
	}
	group.Go(func() error {
		return s.serviceResult("checkpoint worker", groupContext,
			s.runtime.Worker.Run(groupContext, s.options.WorkerInterval,
				s.options.MaxRetries))
	})
	group.Go(func() error {
		return s.serviceResult("landmark manager", groupContext,
			s.runtime.Landmark.Run(groupContext, s.options.LandmarkInterval,
				s.options.MaxRetries))
	})
	group.Go(func() error {
		return s.serviceResult("ACME completion", groupContext,
			s.completion.Run(groupContext, s.options.CompletionInterval,
				s.options.MaxRetries))
	})
	if s.crlRefresh != nil {
		group.Go(func() error {
			ticker := time.NewTicker(s.crlInterval)
			defer ticker.Stop()
			for {
				select {
				case <-groupContext.Done():
					return nil
				case <-ticker.C:
					if err := s.crlRefresh(groupContext); err != nil {
						return s.serviceResult("CRL renewal", groupContext, err)
					}
				}
			}
		})
	}
	if s.publicDistribution != nil {
		group.Go(func() error {
			ticker := time.NewTicker(s.publicInterval)
			defer ticker.Stop()
			for {
				if err := s.publicDistribution.Promote(groupContext); err != nil &&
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

func (s *mtcServices) serviceResult(name string, ctx context.Context, err error) error {
	if ctx.Err() == nil {
		s.gate.active.Store(false)
	}
	if err != nil {
		return fmt.Errorf("MTC %s: %w", name, err)
	}
	if ctx.Err() == nil {
		return fmt.Errorf("MTC %s stopped without cancellation", name)
	}
	return nil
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
	if s.validationState != nil {
		return errors.Join(s.validationState.Close(), s.runtime.Close())
	}
	return s.runtime.Close()
}
