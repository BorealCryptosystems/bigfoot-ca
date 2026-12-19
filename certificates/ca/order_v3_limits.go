// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func configuredOrderV3Limits(requested *config.ACMEOrderLimitsConfig) (
	acmeNoSQL.OrderV3Limits, error,
) {
	if err := requested.Validate(); err != nil {
		return acmeNoSQL.OrderV3Limits{}, err
	}
	if requested == nil {
		return acmeNoSQL.OrderV3Limits{}, nil
	}
	return acmeNoSQL.OrderV3Limits{
		MaxActivePerAccount:        requested.MaxActivePerAccount,
		MaxStoredBytesPerAccount:   requested.MaxStoredBytesPerAccount,
		MaxNewPerAccountWindow:     requested.MaxNewPerAccountWindow,
		MaxNewPerProvisionerWindow: requested.MaxNewPerProvisionerWindow,
		NewOrderWindow:             time.Duration(requested.NewOrderWindowSeconds) * time.Second,
		InvalidRetention:           time.Duration(requested.InvalidRetentionSeconds) * time.Second,
		ValidMinimumRetention:      time.Duration(requested.ValidMinRetentionSeconds) * time.Second,
	}, nil
}
