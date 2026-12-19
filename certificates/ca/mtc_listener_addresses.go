// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"

// validateMTCOptionListenerAddresses covers injected MTC services that are
// absent from the serialized CA configuration.
func validateMTCOptionListenerAddresses(cfg *config.Config, options *mtcOptions) error {
	if options == nil || cfg == nil {
		return nil
	}
	candidate := *cfg
	candidate.MTC = &config.MTCConfig{}
	if options.Distribution != nil {
		candidate.MTC.Distribution = &config.MTCDistributionConfig{
			Address: options.Distribution.address,
		}
	}
	if options.Public != nil {
		candidate.MTC.Public = &config.MTCPublicDistributionConfig{
			Address: options.Public.address,
		}
	}
	return candidate.ValidateListenerAddresses()
}
