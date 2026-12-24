// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
)

// Never expose a handler or open a writer on an unverified restoration.
// The original configuration and the operator's file remain unchanged.
func verifyRecoveryCopy(c *config.Config) (*config.Config, error) {
	if c == nil || !strings.HasPrefix(c.Restoration, "sha256:") {
		return nil, errors.New("authority suspended for offline reconciliation")
	}
	digest, err := poprepair.RecoveryDigest(c)
	if err != nil || digest != c.Restoration {
		return nil, errors.New("restoration does not match the independent checkpoint")
	}
	checked := *c
	checked.Restoration = ""
	return &checked, nil
}
