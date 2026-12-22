// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"reflect"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

// Keep the active listener settings separate from the caller's mutable Config.
// ResolveListenerTLS already owns its slices. Normalize the legacy defaults
// here because full authority validation only fills them after the reload gate.
type listenerSecurity struct {
	policy        config.ListenerTLS
	minimum       config.TLSVersion
	maximum       config.TLSVersion
	suites        config.CipherSuites
	renegotiation bool
}

func snapshotListenerSecurity(options *config.TLSOptions, policy config.ListenerTLS) listenerSecurity {
	if options == nil {
		options = &config.DefaultTLSOptions
	}
	s := listenerSecurity{
		policy:        policy,
		minimum:       options.MinVersion,
		maximum:       options.MaxVersion,
		renegotiation: options.Renegotiation,
		suites:        slices.Clone(options.CipherSuites),
	}
	if s.minimum == 0 {
		s.minimum = config.DefaultTLSMinVersion
	}
	if s.maximum == 0 {
		s.maximum = config.DefaultTLSMaxVersion
	}
	if len(s.suites) == 0 {
		s.suites = slices.Clone(config.DefaultTLSOptions.CipherSuites)
	}
	return s
}

func (s listenerSecurity) allowsReload(next listenerSecurity) bool {
	if s.policy.Explicit {
		return reflect.DeepEqual(s, next)
	}
	// A legacy configuration can already enforce strict version and suite
	// bounds without using any of the new allowlists.
	if next.minimum < s.minimum || next.maximum > s.maximum || next.renegotiation && !s.renegotiation {
		return false
	}
	for _, suite := range next.suites {
		if !slices.Contains(s.suites, suite) {
			return false
		}
	}
	return true
}

// The renewer retains the last working identity when the callback fails.
// Capture immutable settings before starting it, independently of reloads.
func (s listenerSecurity) checkedRenewal(renew RenewFunc, legacyPQ bool) RenewFunc {
	options := &config.TLSOptions{
		MinVersion:   s.minimum,
		MaxVersion:   s.maximum,
		CipherSuites: s.suites,
	}
	if legacyPQ {
		options.MinVersion = 1.3
		options.MaxVersion = 1.3
	}
	return func() (*tls.Certificate, error) {
		identity, err := renew()
		if err != nil {
			return nil, err
		}
		if legacyPQ {
			if err := validatePQServerCertificate(identity); err != nil {
				return nil, err
			}
		}
		if err := server.ValidateRenewedIdentity(s.policy, options.TLSConfig(), identity); err != nil {
			return nil, err
		}
		return identity, nil
	}
}
