// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net"
	"net/url"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// IssuerService fixes the public listener identities independently of each
// issuer revision. It owns the runtime, not the shared guard or registry.
type IssuerService struct {
	runtime           *authority.IssuerRuntime
	address, insecure string
	names             []string
}

// NewIssuerService constructs a local distribution reader. Start by
// activating or reopening a revision through Runtime, then attach the
// service with WithIssuerService. Close Runtime after stopping the CA.
func NewIssuerService(cfg *config.Config, s *registry.Store, g *registry.Guard, lifetime time.Duration) (*IssuerService, error) {
	if cfg == nil || cfg.AuthorityConfig == nil || !cfg.CRL.IsEnabled() || len(cfg.DNSNames) == 0 || len(cfg.DNSNames) > registry.MaxPlanBindings || cfg.Address == "" {
		return nil, registry.ErrInvalid
	}
	service := &IssuerService{address: cfg.Address, insecure: cfg.InsecureAddress, names: slices.Clone(cfg.DNSNames)}
	r, err := authority.NewIssuerRuntime(s, g, lifetime, service.bind, cfg.AuthorityConfig.Provisioners)
	if err != nil {
		return nil, err
	}
	service.runtime = r
	return service, nil
}

// Runtime returns the local revision coordinator for this service.
func (s *IssuerService) Runtime() *authority.IssuerRuntime { return s.runtime }

func (s *IssuerService) matches(cfg *config.Config) bool {
	return s != nil && s.runtime != nil && cfg != nil && cfg.CRL.IsEnabled() && cfg.Address == s.address &&
		cfg.InsecureAddress == s.insecure && slices.Equal(s.names, cfg.DNSNames)
}

func (s *IssuerService) bind(x *authority.ScopedLists, locations []string) (authority.ReadList, error) {
	if err := s.checkLocations(locations); err != nil {
		return nil, err
	}
	return api.LocalCRLReader(x, locations)
}
func (s *IssuerService) checkLocations(locations []string) error {
	for _, raw := range locations {
		if !registry.ValidDistributionPoint(raw) {
			return registry.ErrInvalid
		}
		u, err := url.Parse(raw)
		if err != nil || !slices.Contains(s.names, u.Hostname()) {
			return registry.ErrInvalid
		}
		listener, port := s.address, "443"
		switch u.Scheme {
		case "http":
			listener, port = s.insecure, "80"
		case "https":
		default:
			return registry.ErrInvalid
		}
		if u.Port() != "" {
			port = u.Port()
		}
		_, actual, err := net.SplitHostPort(listener)
		if err != nil || actual != port || actual == "0" {
			return registry.ErrConflict
		}
	}
	return nil
}

// WithIssuerService selects the local multi-issuer runtime. A missing,
// duplicate or unverified service is an error, never a legacy fallback.
// Use Runtime().Activate for changes while serving.
func WithIssuerService(service *IssuerService) Option {
	return func(o *options) {
		if o.issuerService != nil || service == nil {
			o.issuerService = &IssuerService{}
			return
		}
		o.issuerService = service
	}
}
