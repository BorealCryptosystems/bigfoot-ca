// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"context"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

func runIssuerServer(cfg *config.Config, filename, reference string, options []ca.Option) error {
	var owned *ca.LocalIssuerService
	var err error
	if reference != "" {
		owned, err = ca.LoadIssuerServiceForRestore(context.Background(), cfg, filename, reference)
	} else {
		owned, err = ca.LoadIssuerService(context.Background(), cfg, filename)
	}
	if err != nil {
		return err
	}
	srv, err := ca.New(cfg, append(options, ca.WithIssuerService(owned.Service()))...)
	if err != nil {
		return errors.Join(err, owned.Close())
	}
	go ca.StopReloaderHandler(srv)
	runErr := srv.Run()
	if errors.Is(runErr, http.ErrServerClosed) {
		runErr = nil
	}
	if stopErr := srv.Stop(); stopErr != nil {
		return errors.Join(runErr, stopErr,
			errors.New("issuer resources retained after incomplete server shutdown"))
	}
	return errors.Join(runErr, owned.Close())
}
