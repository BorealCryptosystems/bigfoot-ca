// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// attachMTCGenerationUpdate borrows the lifecycle stores and the private
// listener. Their existing owners retain shutdown responsibility. An unreadable
// generation refuses this route without disabling historical proof reads.
func (ca *CA) attachMTCGenerationUpdate(validator mtcLifecycleValidator) error {
	options := ca.mtc.options.Distribution
	if options == nil || options.trustUpdateOrigin == "" {
		return nil
	}
	if ca.mtcDistributionSrv == nil {
		return errors.New("MTC trust update requires private distribution")
	}
	var state *truststate.GenerationStore
	switch current := validator.(type) {
	case *mtcGenerationLifecycleValidator:
		state = current.state
	case *mtcUnavailableLifecycleValidator:
		// The configured state is known but unavailable, never silently replaced.
	default:
		return errors.New("MTC trust update requires generation lifecycle state")
	}
	handler, err := mtcGenerationDistributionHandler(ca.mtcDistributionSrv.Handler, state, *options)
	if err != nil {
		return err
	}
	ca.mtcDistributionSrv.Handler = handler
	return nil
}

func mtcGenerationDistributionHandler(resources http.Handler, state *truststate.GenerationStore,
	options mtcDistributionOptions,
) (http.Handler, error) {
	if resources == nil || options.tls == nil || len(options.tls.Certificates) != 1 ||
		len(options.tls.Certificates[0].Certificate) == 0 || len(options.readers) == 0 ||
		options.limits.MaxConcurrent <= 0 {
		return nil, errMTCServices
	}
	origin, err := url.Parse(options.trustUpdateOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, errMTCServices
	}
	leaf, err := x509.ParseCertificate(options.tls.Certificates[0].Certificate[0])
	if err != nil || leaf.VerifyHostname(origin.Hostname()) != nil {
		return nil, errMTCServices
	}
	readers := make(map[[32]byte]http.Handler, len(options.readers))
	for _, reader := range options.readers {
		var handler http.Handler
		if state != nil {
			var err error
			handler, err = transport.NewPrivateGenerationTrustUpdateHandler(state,
				transport.GenerationService{
					Origin:           options.trustUpdateOrigin,
					CertificateDER:   options.tls.Certificates[0].Certificate[0],
					MaxResponseBytes: int64(options.limits.MaxResponseBytes),
				}, reader, transport.Limits{MaxBodyBytes: 1, MaxConcurrent: options.limits.MaxConcurrent})
			if err != nil {
				return nil, err
			}
		}
		readers[reader] = handler
	}
	// One bound covers both routes and all readers, rather than multiplying
	// the configured concurrency by the number of reader certificates.
	admission := make(chan struct{}, options.limits.MaxConcurrent)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		handler, allowed := readers[sha256.Sum256(r.TLS.PeerCertificates[0].Raw)]
		if !allowed {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		select {
		case admission <- struct{}{}:
			defer func() { <-admission }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/internal/mtc/trust") {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet || r.URL.Path != "/internal/mtc/trust/state" ||
				r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery {
				http.NotFound(w, r)
				return
			}
			if handler == nil {
				http.Error(w, "trust unavailable", http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(w, r)
			return
		}
		resources.ServeHTTP(w, r)
	}), nil
}
