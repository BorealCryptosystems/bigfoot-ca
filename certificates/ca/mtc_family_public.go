// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

func newMTCFamilyPublicDistributionServer(ctx context.Context, family *mtcFamilyRuntime,
	public mtcPublicDistributionOptions, authority *authority.Authority, health ...func() error,
) (*server.Server, *transport.PublicFamilyDistribution, error) {
	if ctx == nil || family == nil || public.address == "" || public.crlPath == "" ||
		authority == nil || public.tls == nil || public.tls.MinVersion < tls.VersionTLS13 ||
		public.tls.ClientAuth != tls.NoClientCert || len(public.tls.Certificates) == 0 ||
		public.readHeaderTimeout <= 0 || public.readTimeout < public.readHeaderTimeout ||
		public.writeTimeout <= 0 || public.idleTimeout <= 0 {
		return nil, nil, errors.New("MTC public family distribution is incomplete")
	}
	source := func(ctx context.Context, number uint16) (transport.PrivateDistribution, error) {
		opened, options, err := family.forNumber(ctx, number)
		if err != nil {
			return transport.PrivateDistribution{}, err
		}
		trust := options.Runtime.Trust
		result := transport.PrivateDistribution{
			Journal:      opened.Journal,
			View:         opened.View,
			Mirror:       options.Runtime.Mirror.(transport.MirrorClient),
			CAID:         trust.CAID,
			MirrorID:     trust.MirrorID,
			LogNumber:    number,
			CAPublic:     trust.CAPublic,
			MirrorPublic: trust.MirrorPublic,
		}
		result.ConfirmedCheckpoint = family.confirmedCheckpoint(number)
		return result, nil
	}
	publicOptions := transport.PublicFamilyOptions{
		Limits:                public.limits,
		MaxEntriesPerLog:      family.base.Runtime.MaxBatch,
		MaxCheckpointAge:      public.checkpointAge,
		PromotionInterval:     public.promotionInterval,
		LDPCheckpointInterval: public.ldpCheckpointInterval,
		LDPRequestTimeout:     public.writeTimeout,
		PrefixPath:            public.prefixPath,
		LDPEnabled:            family.ldp != nil,
	}
	var distribution *transport.PublicFamilyDistribution
	var err error
	if family.fenced == nil {
		distribution, err = transport.NewPublicFamilyDistribution(ctx, family.family, source, publicOptions)
	} else {
		if family.publicFenced == nil {
			return nil, nil, errMTCServices
		}
		distribution, err = transport.NewFencedPublicFamilyDistribution(ctx, family.family, source, publicOptions,
			family.publicFenced, func(ctx context.Context, selected *transport.PublicDistribution) (bool, error) {
				return restoreMTCSQLPublicSelected(ctx, family.owner, selected, false)
			})
	}
	if err != nil {
		return nil, nil, err
	}
	resources := distribution.Handler()
	admission := make(chan struct{}, public.limits.MaxConcurrent)
	// The CRL belongs to the whole CA and keeps the existing publication
	// mechanism. It does not select an issuer from a journal path.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case admission <- struct{}{}:
			defer func() { <-admission }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if len(health) != 0 && health[0] != nil && health[0]() != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "MTC publication unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == public.crlPath {
			serveMTCPublicCRL(w, r, authority, public.limits.MaxResponseBytes)
			return
		}
		resources.ServeHTTP(w, r)
	})
	listener := server.New(public.address, handler, public.tls)
	listener.ReadHeaderTimeout = public.readHeaderTimeout
	listener.ReadTimeout = public.readTimeout
	listener.WriteTimeout = public.writeTimeout
	listener.IdleTimeout = public.idleTimeout
	return listener, distribution, nil
}
