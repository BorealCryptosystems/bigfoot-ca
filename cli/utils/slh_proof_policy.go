// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

// SLHProofPolicy reads the explicit CLI overrides of the CA's SLH proof defaults.
// Limits are positive byte ceilings, not preallocated buffers.
func SLHProofPolicy(ctx *cli.Context) (config.SLHProofPolicy, error) {
	if ctx == nil {
		return config.SLHProofPolicy{}, errors.New("SLH proof policy context is missing")
	}
	policy := (&config.Config{}).EffectiveSLHProofPolicy()
	for _, limit := range []struct {
		flag   string
		target *int64
	}{
		{"slh-proof-max-jws-bytes", &policy.JWSBytes},
		{"slh-proof-max-csr-bytes", &policy.CSRDERBytes},
		{"slh-proof-max-certificate-bytes", &policy.CertificateDERBytes},
		{"slh-proof-max-chain-bytes", &policy.ChainDERBytes},
		{"slh-proof-max-application-bytes", &policy.ApplicationBytes},
		{"slh-proof-max-body-bytes", &policy.BodyBytes},
		{"slh-proof-max-response-bytes", &policy.ResponseBytes},
		{"slh-proof-max-header-bytes", &policy.HeaderBytes},
	} {
		if ctx.IsSet(limit.flag) || ctx.GlobalIsSet(limit.flag) {
			value := ctx.Int64(limit.flag)
			if !ctx.IsSet(limit.flag) {
				value = ctx.GlobalInt64(limit.flag)
			}
			if value <= 0 || value == int64(^uint64(0)>>1) {
				return config.SLHProofPolicy{}, errors.New("SLH proof byte limit must be positive and finite")
			}
			*limit.target = value
		}
	}
	if ctx.IsSet("slh-proof-max-certificates") || ctx.GlobalIsSet("slh-proof-max-certificates") {
		policy.MaxCertificates = ctx.Int("slh-proof-max-certificates")
		if !ctx.IsSet("slh-proof-max-certificates") {
			policy.MaxCertificates = ctx.GlobalInt("slh-proof-max-certificates")
		}
		if policy.MaxCertificates <= 0 {
			return config.SLHProofPolicy{}, errors.New("SLH proof certificate count must be positive")
		}
	}
	if ctx.IsSet("slh-proof-lifetime") || ctx.GlobalIsSet("slh-proof-lifetime") {
		policy.Lifetime = ctx.Duration("slh-proof-lifetime")
		if !ctx.IsSet("slh-proof-lifetime") {
			policy.Lifetime = ctx.GlobalDuration("slh-proof-lifetime")
		}
		if policy.Lifetime < time.Second {
			return config.SLHProofPolicy{}, errors.New("SLH proof lifetime must be at least one second")
		}
	}
	return policy, nil
}
