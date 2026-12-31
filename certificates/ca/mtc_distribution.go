// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

type mtcPublicDistributionOptions struct {
	address               string
	prefixPath            string
	crlPath               string
	tls                   *tls.Config
	limits                transport.DistributionLimits
	checkpointAge         time.Duration
	promotionInterval     time.Duration
	ldpCheckpointInterval time.Duration
	readHeaderTimeout     time.Duration
	readTimeout           time.Duration
	writeTimeout          time.Duration
	idleTimeout           time.Duration
}

func loadMTCPublicDistributionOptions(source *config.MTCPublicDistributionConfig,
	password []byte,
) (*mtcPublicDistributionOptions, error) {
	if source == nil {
		return nil, errors.New("MTC public distribution configuration is absent")
	}
	prefix, err := url.Parse(source.PrefixURL)
	if err != nil || prefix.Scheme != "https" || prefix.Host == "" {
		return nil, errors.New("MTC public prefix URL is invalid")
	}
	crl, err := url.Parse(source.CRLURL)
	if err != nil || crl.Scheme != "https" || crl.Host != prefix.Host ||
		crl.Path == "" {
		return nil, errors.New("MTC public CRL URL is invalid")
	}
	identity, err := loadMTCClientIdentity(source.ServerCert,
		source.ServerKey, password)
	if err != nil || !mtcLabServerUsage(identity.Leaf) {
		return nil, errors.New("MTC public distribution server identity is invalid")
	}
	host, _, err := net.SplitHostPort(source.Address)
	name := source.ServerName
	if name == "" {
		name = host
	}
	if err != nil || identity.Leaf.VerifyHostname(name) != nil ||
		identity.Leaf.VerifyHostname(prefix.Hostname()) != nil ||
		time.Now().Before(identity.Leaf.NotBefore) ||
		time.Now().After(identity.Leaf.NotAfter) {
		return nil, errors.New("MTC public distribution certificate does not cover listener")
	}
	selection := source.PromotionInterval.Duration
	if source.LDPCheckpointInterval != nil {
		selection = source.LDPCheckpointInterval.Duration
	}
	return &mtcPublicDistributionOptions{
		ldpCheckpointInterval: selection,
		address:               source.Address,
		prefixPath:            prefix.Path,
		crlPath:               crl.Path,
		tls: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{identity},
			ClientAuth:   tls.NoClientCert,
		},
		limits: transport.DistributionLimits{
			MaxResponseBytes:   source.MaxResponseBytes,
			MaxConcurrent:      source.MaxConcurrent,
			MaxActiveLandmarks: source.MaxActiveLandmarks,
		},
		checkpointAge:     source.MaxCheckpointAge.Duration,
		promotionInterval: source.PromotionInterval.Duration,
		readHeaderTimeout: source.ReadHeaderTimeout.Duration,
		readTimeout:       source.ReadTimeout.Duration,
		writeTimeout:      source.WriteTimeout.Duration,
		idleTimeout:       source.IdleTimeout.Duration,
	}, nil
}

func newMTCPublicDistributionServer(opened *runtime.Runtime,
	options runtime.Options, public mtcPublicDistributionOptions,
	authority *authority.Authority, health ...func() error,
) (*server.Server, *transport.PublicDistribution, error) {
	return newMTCPublicDistributionServerWithPolicy(opened, options,
		public, authority, false, health...)
}

// The fenced SQL public listener can continue serving already promoted,
// fresh data after owner loss. It never uses owner health to grant promotion.
func newMTCPublicDistributionServerFenced(opened *runtime.Runtime,
	options runtime.Options, public mtcPublicDistributionOptions,
	authority *authority.Authority, health func() error,
) (*server.Server, *transport.PublicDistribution, error) {
	if health == nil {
		return nil, nil, errors.New("MTC SQL public health check is absent")
	}
	return newMTCPublicDistributionServerWithPolicy(opened, options,
		public, authority, true, health)
}

func newMTCPublicDistributionServerWithPolicy(opened *runtime.Runtime,
	options runtime.Options, public mtcPublicDistributionOptions,
	authority *authority.Authority, readAfterOwnerLoss bool,
	health ...func() error,
) (*server.Server, *transport.PublicDistribution, error) {
	mirror, ok := options.Mirror.(transport.MirrorClient)
	if !ok || opened == nil || opened.Journal == nil || opened.View == nil ||
		public.address == "" || public.crlPath == "" ||
		authority == nil || public.tls == nil ||
		public.tls.MinVersion < tls.VersionTLS13 ||
		public.tls.ClientAuth != tls.NoClientCert {
		return nil, nil, errors.New("MTC public distribution is incomplete")
	}
	trust := options.Trust
	distribution, err := transport.NewPublicDistribution(
		transport.PrivateDistribution{
			Journal: opened.Journal, View: opened.View, Mirror: mirror,
			CAID: trust.CAID, MirrorID: trust.MirrorID,
			LogNumber: trust.LogNumber, CAPublic: trust.CAPublic,
			MirrorPublic: trust.MirrorPublic, Limits: public.limits,
		}, public.checkpointAge, public.prefixPath)
	if err != nil {
		return nil, nil, err
	}
	distribution.LDPEnabled = options.LDP != nil
	distribution.PromotionInterval = public.promotionInterval
	distribution.LDPCheckpointInterval = public.ldpCheckpointInterval
	distribution.LDPRequestTimeout = public.writeTimeout
	resources := distribution.Handler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !readAfterOwnerLoss && len(health) != 0 &&
			health[0] != nil && health[0]() != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "MTC publication unavailable", http.StatusServiceUnavailable)
			return
		}
		// In fenced mode, snapshot and CRL freshness independently guard
		// reads after loss of the SQL owner generation.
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

type mtcDistributionOptions struct {
	trustUpdateOrigin string
	address           string
	tls               *tls.Config
	readers           [][32]byte
	limits            transport.DistributionLimits
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
}

func newMTCDistributionServer(opened *runtime.Runtime,
	options runtime.Options, distribution mtcDistributionOptions,
	health ...func() error,
) (*server.Server, error) {
	return newMTCDistributionServerWithCheckpoint(opened, options,
		distribution, nil, health...)
}

func newMTCDistributionServerWithCheckpoint(opened *runtime.Runtime,
	options runtime.Options, distribution mtcDistributionOptions,
	confirmed func() (checkpoint.State, bool, error),
	health ...func() error,
) (*server.Server, error) {
	mirror, ok := options.Mirror.(transport.MirrorClient)
	if !ok || opened == nil || opened.Journal == nil || opened.View == nil ||
		distribution.address == "" || distribution.tls == nil ||
		distribution.tls.MinVersion < tls.VersionTLS13 ||
		distribution.tls.ClientAuth != tls.RequireAndVerifyClientCert ||
		distribution.tls.ClientCAs == nil ||
		len(distribution.tls.Certificates) == 0 ||
		distribution.readHeaderTimeout <= 0 ||
		distribution.readTimeout < distribution.readHeaderTimeout ||
		distribution.writeTimeout <= 0 || distribution.idleTimeout <= 0 {
		return nil, errors.New("MTC private distribution requires mTLS and a remote mirror")
	}
	trust := options.Trust
	resources, err := (transport.PrivateDistribution{
		Journal: opened.Journal, View: opened.View, Mirror: mirror,
		ConfirmedCheckpoint: confirmed,
		CAID:                trust.CAID, MirrorID: trust.MirrorID,
		LogNumber: trust.LogNumber, CAPublic: trust.CAPublic,
		MirrorPublic: trust.MirrorPublic, Readers: distribution.readers,
		Limits: distribution.limits,
	}).Handler()
	if err != nil {
		return nil, err
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(health) != 0 && health[0] != nil && health[0]() != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "MTC distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		resources.ServeHTTP(w, r)
	})
	listener := server.New(distribution.address, handler, distribution.tls)
	listener.ReadHeaderTimeout = distribution.readHeaderTimeout
	listener.ReadTimeout = distribution.readTimeout
	listener.WriteTimeout = distribution.writeTimeout
	listener.IdleTimeout = distribution.idleTimeout
	return listener, nil
}
