// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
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
