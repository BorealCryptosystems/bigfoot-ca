// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"fmt"
	"net"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

type boundCAListener struct {
	name   string
	server *server.Server
	socket net.Listener
}

// bindListeners binds every configured CA socket before any handler starts.
// This prevents a failed second bind from leaving a first listener serving.
func (ca *CA) bindListeners() ([]boundCAListener, error) {
	configured := []struct {
		name   string
		server *server.Server
	}{
		{"API", ca.srv},
		{"ACME", ca.acmeSrv},
		{"HTTP", ca.insecureSrv},
		{"metrics", ca.metricsSrv},
		{"MTC distribution", ca.mtcDistributionSrv},
		{"MTC public", ca.mtcPublicSrv},
	}
	bound := make([]boundCAListener, 0, len(configured))
	for _, listener := range configured {
		if listener.server == nil {
			continue
		}
		if err := listener.server.ValidateRequiredTLS(); err != nil {
			return nil, errors.Join(fmt.Errorf("validating %s listener: %w", listener.name, err),
				closeBoundCAListeners(bound))
		}
		socket, err := net.Listen("tcp", listener.server.Addr)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("binding %s listener: %w", listener.name, err),
				closeBoundCAListeners(bound))
		}
		bound = append(bound, boundCAListener{listener.name, listener.server, socket})
	}
	return bound, nil
}

func closeBoundCAListeners(bound []boundCAListener) error {
	var closeErr error
	for _, listener := range bound {
		closeErr = errors.Join(closeErr, listener.socket.Close())
	}
	return closeErr
}
