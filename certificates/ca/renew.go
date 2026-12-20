package ca

import (
	"context"
	"crypto/tls"
	"math/rand"
	"sync"
	"time"

	"github.com/pkg/errors"
)

// RenewFunc defines the type of the functions used to get a new tls
// certificate.
type RenewFunc func() (*tls.Certificate, error)

var minCertDuration = time.Minute

// A failed renewal must not spin on an operator-supplied near-zero jitter.
const minTLSRenewRetry = time.Second

type tlsRenewerState uint8

const (
	tlsRenewerReady tlsRenewerState = iota
	tlsRenewerRunning
	tlsRenewerPaused
	tlsRenewerStopped
)

// TLSRenewer automatically renews a tls certificate using a RenewFunc.
type TLSRenewer struct {
	fixedExpiry      bool
	renewMutex       sync.RWMutex
	RenewCertificate RenewFunc
	cert             *tls.Certificate
	timer            *time.Timer
	renewBefore      time.Duration
	renewJitter      time.Duration
	certNotAfter     time.Time
	state            tlsRenewerState
	renewing         bool
	renewalsIdle     chan struct{}
}

type tlsRenewerOptions func(r *TLSRenewer) error

// WithRenewBefore sets the time before expiry to renew. A negative value is
// rejected by NewTLSRenewer; zero selects its default.
func WithRenewBefore(b time.Duration) func(r *TLSRenewer) error {
	return func(r *TLSRenewer) error {
		r.renewBefore = b
		return nil
	}
}

// WithRenewJitter sets the renewal jitter. A negative value is rejected by
// NewTLSRenewer; zero selects its default. Failed-renewal retries have a
// one-second minimum even when a smaller positive jitter is configured.
func WithRenewJitter(j time.Duration) func(r *TLSRenewer) error {
	return func(r *TLSRenewer) error {
		r.renewJitter = j
		return nil
	}
}

// NewTLSRenewer creates a TLSRenewer for the given cert. It will use the given
// RenewFunc to get a new certificate when required.
func NewTLSRenewer(cert *tls.Certificate, fn RenewFunc, opts ...tlsRenewerOptions) (*TLSRenewer, error) {
	r := &TLSRenewer{
		RenewCertificate: fn,
		cert:             cert,
		certNotAfter:     cert.Leaf.NotAfter.Add(-1 * time.Minute),
	}

	for _, f := range opts {
		if err := f(r); err != nil {
			return nil, errors.Wrap(err, "error applying options")
		}
	}

	// Use the current time to calculate the initial period. Using a notBefore
	// in the past might set a renewBefore too large, causing continuous
	// renewals due to the negative values in nextRenewDuration.
	period := cert.Leaf.NotAfter.Sub(time.Now().Truncate(time.Second))
	if period < minCertDuration {
		return nil, errors.Errorf("period must be greater than or equal to %s, but got %v.", minCertDuration, period)
	}
	// By default we will try to renew the cert before 2/3 of the validity
	// period have expired.
	if r.renewBefore == 0 {
		r.renewBefore = period / 3
	}
	// By default we set the jitter to 1/20th of the validity period.
	if r.renewJitter == 0 {
		r.renewJitter = period / 20
	}
	if r.renewBefore <= 0 || r.renewJitter <= 0 {
		return nil, errors.New("TLS renewal intervals must be positive")
	}

	return r, nil
}

// Run starts the certificate renewer for the given certificate.
func (r *TLSRenewer) Run() {
	r.renewMutex.Lock()
	defer r.renewMutex.Unlock()
	if r.state != tlsRenewerReady {
		return
	}
	r.state = tlsRenewerRunning
	if r.fixedExpiry {
		return
	}
	next := r.nextRenewDuration(r.cert.Leaf.NotAfter)
	r.timer = time.AfterFunc(next, r.renewCertificate)
}

func (r *TLSRenewer) startPaused() error {
	r.renewMutex.Lock()
	defer r.renewMutex.Unlock()
	if r.state != tlsRenewerReady {
		return errors.New("TLS renewer is not ready for deferred startup")
	}
	r.state = tlsRenewerPaused
	return nil
}

// PauseAndWait stops new timer and handshake renewals while preserving the
// ability to resume the same authority if a reload never commits.
func (r *TLSRenewer) PauseAndWait(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil TLS renewer pause context")
	}
	r.renewMutex.Lock()
	if r.state == tlsRenewerStopped {
		r.renewMutex.Unlock()
		return errors.New("TLS renewer is stopped")
	}
	r.state = tlsRenewerPaused
	if r.timer != nil {
		r.timer.Stop()
	}
	idle := r.renewalsIdle
	r.renewMutex.Unlock()
	if idle == nil {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Resume restarts renewal after a reversible pause. Stop is terminal.
func (r *TLSRenewer) Resume() bool {
	r.renewMutex.Lock()
	defer r.renewMutex.Unlock()
	if r.state != tlsRenewerPaused {
		return r.state == tlsRenewerRunning
	}
	r.state = tlsRenewerRunning
	if !r.fixedExpiry && !r.renewing {
		next := r.nextRenewDuration(r.cert.Leaf.NotAfter)
		if r.timer == nil {
			r.timer = time.AfterFunc(next, r.renewCertificate)
		} else {
			r.timer.Reset(next)
		}
	}
	return true
}

// ValidAt checks the currently installed certificate without invoking the
// signer, so a prepared listener cannot adopt a certificate that expired
// while a reload was waiting for its old resources to quiesce.
func (r *TLSRenewer) ValidAt(now time.Time) bool {
	r.renewMutex.RLock()
	defer r.renewMutex.RUnlock()
	if r.cert == nil || r.cert.Leaf == nil {
		return false
	}
	return !now.Before(r.cert.Leaf.NotBefore) && now.Before(r.cert.Leaf.NotAfter)
}

// RunContext starts the certificate renewer for the given certificate.
func (r *TLSRenewer) RunContext(ctx context.Context) {
	r.Run()
	go func() {
		<-ctx.Done()
		r.Stop()
	}()
}

// Stop terminally prevents new renewals. It does not wait for a callback
// already executing; callers closing the signer must use StopAndWait.
func (r *TLSRenewer) Stop() bool {
	r.renewMutex.Lock()
	defer r.renewMutex.Unlock()
	r.state = tlsRenewerStopped
	if r.timer != nil {
		return r.timer.Stop()
	}
	return true
}

// StopAndWait prevents new renewals and waits for callbacks already admitted.
// A timed-out wait does not make it safe to close the callback's authority.
func (r *TLSRenewer) StopAndWait(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil TLS renewer shutdown context")
	}
	r.Stop()
	r.renewMutex.RLock()
	idle := r.renewalsIdle
	r.renewMutex.RUnlock()
	if idle == nil {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// GetCertificate returns the current server certificate.
//
// This method is set in the tls.Config GetCertificate property.
func (r *TLSRenewer) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.getCertificate(), nil
}

// GetCertificateForCA returns the current server certificate. It can only be
// used if the renew function creates the new certificate and do not uses a TLS
// request. It's intended to be use by the certificate authority server.
//
// This method is set in the tls.Config GetCertificate property.
func (r *TLSRenewer) GetCertificateForCA(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.getCertificateForCA(), nil
}

// GetClientCertificate returns the current client certificate.
//
// This method is set in the tls.Config GetClientCertificate property.
func (r *TLSRenewer) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return r.getCertificate(), nil
}

// getCertificate returns the certificate using a read-only lock.
//
// Known issue: It cannot renew an expired certificate because the /renew
// endpoint requires a valid client certificate. The certificate can expire
// if the timer does not fire e.g. when the CA is run from a laptop that
// enters sleep mode.
func (r *TLSRenewer) getCertificate() *tls.Certificate {
	r.renewMutex.RLock()
	cert := r.cert
	r.renewMutex.RUnlock()
	return cert
}

// getCertificateForCA returns the certificate using a read-only lock. It will
// automatically renew the certificate if it has expired.
func (r *TLSRenewer) getCertificateForCA() *tls.Certificate {
	r.renewMutex.RLock()
	// Force certificate renewal if the timer didn't run.
	// This is an special case that can happen after a computer sleep.
	if !r.fixedExpiry && r.state == tlsRenewerRunning && time.Now().After(r.certNotAfter) {
		r.renewMutex.RUnlock()
		r.renewCertificate()
		r.renewMutex.RLock()
	}
	cert := r.cert
	r.renewMutex.RUnlock()
	return cert
}

func (r *TLSRenewer) renewCertificate() {
	r.renewMutex.Lock()
	if r.state != tlsRenewerRunning || r.renewing {
		r.renewMutex.Unlock()
		return
	}
	r.renewing = true
	r.renewalsIdle = make(chan struct{})
	r.renewMutex.Unlock()

	var next time.Duration
	cert, err := r.RenewCertificate()
	if err == nil && (cert == nil || cert.Leaf == nil) {
		err = errors.New("TLS renewal returned a certificate without a parsed leaf")
	}
	if err != nil {
		next = r.renewJitter / 2
		if next < minTLSRenewRetry {
			next = minTLSRenewRetry
		}
		next += time.Duration(mathRandInt63n(int64(next)))
	} else {
		next = r.nextRenewDuration(cert.Leaf.NotAfter)
	}
	r.renewMutex.Lock()
	if err == nil && r.state != tlsRenewerStopped {
		r.cert = cert
		r.certNotAfter = cert.Leaf.NotAfter.Add(-1 * time.Minute)
	}
	if r.state == tlsRenewerRunning {
		if r.timer != nil {
			r.timer.Reset(next)
		}
	}
	r.renewing = false
	close(r.renewalsIdle)
	r.renewalsIdle = nil
	r.renewMutex.Unlock()
}

func (r *TLSRenewer) nextRenewDuration(notAfter time.Time) time.Duration {
	d := time.Until(notAfter).Truncate(time.Second) - r.renewBefore
	n := mathRandInt63n(int64(r.renewJitter))
	d -= time.Duration(n)
	if d < 0 {
		d = 0
	}
	return d
}

//nolint:gosec // not used for cryptographic security
func mathRandInt63n(n int64) int64 {
	return rand.Int63n(n)
}
