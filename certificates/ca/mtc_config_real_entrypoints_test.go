// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func runConfiguredMTCServiceCase(t *testing.T,
	prepare func(*testing.T, *config.Config),
	beforeStart func(*config.Config),
	inspect func(*testing.T, *CA, error, *config.Config, mtcOptions, []net.Listener),
	mirrorFault ...func(http.Handler) http.Handler,
) {
	runConfiguredMTCServiceCaseWithStopHook(t, prepare, beforeStart, inspect, nil, mirrorFault...)
}

func runConfiguredMTCServiceCaseWithStopHook(t *testing.T,
	prepare func(*testing.T, *config.Config),
	beforeStart func(*config.Config),
	inspect func(*testing.T, *CA, error, *config.Config, mtcOptions, []net.Listener),
	afterStop func(*testing.T, *config.Config, tls.Certificate, []byte),
	mirrorFault ...func(http.Handler) http.Handler,
) {
	runConfiguredMTCServiceCaseWithMirrorHook(t, prepare, beforeStart, inspect, afterStop, nil, mirrorFault...)
}

func TestCAStartsMTCFromConfigurationWithRealServices(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		// Keep the fixture CRL within the 30-minute MTC issuer lifetime.
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, nil)
}

func runCAStartsMTCFromConfigurationWithRealServices(t *testing.T,
	prepare func(*testing.T, *config.Config),
) {
	runConfiguredMTCServiceCase(t, prepare, nil, nil)
}
