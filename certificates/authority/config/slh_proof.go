// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"math"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

const (
	DefaultSLHProofJWSBytes         int64 = 96 << 10
	DefaultSLHProofCSRDERBytes      int64 = 96 << 10
	DefaultSLHProofCertificateBytes int64 = 64 << 10
	DefaultSLHProofChainBytes       int64 = 256 << 10
	DefaultSLHProofApplicationBytes int64 = 96 << 10
	DefaultSLHProofBodyBytes        int64 = 768 << 10
	DefaultSLHProofResolutionBytes  int64 = 768 << 10
	DefaultSLHProofResponseBytes    int64 = 1 << 20
	DefaultSLHProofHeaderBytes      int64 = 16 << 10
	DefaultSLHProofMaxCertificates        = 4
	DefaultSLHProofLifetime               = 120 * time.Second
	DefaultSLHProofClockSkew              = time.Duration(0)
)

// SLHProofOptions configures the opt-in proof protocol for a classic or
// ML-DSA issuer. An SLH issuer selects the protocol by its X.509 profile.
// Every size is a byte count, not a preallocated buffer. A lower total body
// limit can refuse a field that remains below its individual limit.
// MaxResolutionBytes separately bounds a fingerprint lookup's aggregate
// public certificate directory and historical issuer-path records.
type SLHProofOptions struct {
	Enabled                bool                  `json:"enabled,omitempty"`
	MaxJWSBytes            *int64                `json:"maxJWSBytes,omitempty"`
	MaxCSRDERBytes         *int64                `json:"maxCSRDERBytes,omitempty"`
	MaxCertificateDERBytes *int64                `json:"maxCertificateDERBytes,omitempty"`
	MaxChainDERBytes       *int64                `json:"maxChainDERBytes,omitempty"`
	MaxCertificates        *int                  `json:"maxCertificates,omitempty"`
	MaxApplicationBytes    *int64                `json:"maxApplicationBytes,omitempty"`
	MaxBodyBytes           *int64                `json:"maxBodyBytes,omitempty"`
	MaxResolutionBytes     *int64                `json:"maxResolutionBytes,omitempty"`
	MaxResponseBytes       *int64                `json:"maxResponseBytes,omitempty"`
	MaxHeaderBytes         *int64                `json:"maxHeaderBytes,omitempty"`
	Lifetime               *provisioner.Duration `json:"lifetime,omitempty"`
	ClockSkew              *provisioner.Duration `json:"clockSkew,omitempty"`
}

// SLHProofPolicy is the effective per-authority protocol policy. It is
// independent of the previously admitted composite request limits.
type SLHProofPolicy struct {
	JWSBytes            int64
	CSRDERBytes         int64
	CertificateDERBytes int64
	ChainDERBytes       int64
	MaxCertificates     int
	ApplicationBytes    int64
	BodyBytes           int64
	ResolutionBytes     int64
	ResponseBytes       int64
	HeaderBytes         int64
	Lifetime            time.Duration
	ClockSkew           time.Duration
}

// EffectiveSLHProofPolicy applies documented defaults only to absent fields.
// Explicit zero or negative values are rejected by ValidateSLHProofOptions.
func (c *Config) EffectiveSLHProofPolicy() SLHProofPolicy {
	policy := SLHProofPolicy{
		JWSBytes:            DefaultSLHProofJWSBytes,
		CSRDERBytes:         DefaultSLHProofCSRDERBytes,
		CertificateDERBytes: DefaultSLHProofCertificateBytes,
		ChainDERBytes:       DefaultSLHProofChainBytes,
		MaxCertificates:     DefaultSLHProofMaxCertificates,
		ApplicationBytes:    DefaultSLHProofApplicationBytes,
		BodyBytes:           DefaultSLHProofBodyBytes,
		ResolutionBytes:     DefaultSLHProofResolutionBytes,
		ResponseBytes:       DefaultSLHProofResponseBytes,
		HeaderBytes:         DefaultSLHProofHeaderBytes,
		Lifetime:            DefaultSLHProofLifetime,
		ClockSkew:           DefaultSLHProofClockSkew,
	}
	if c == nil || c.AuthorityConfig == nil || c.AuthorityConfig.SLHProof == nil {
		return policy
	}
	opts := c.AuthorityConfig.SLHProof
	for _, value := range []struct {
		configured *int64
		target     *int64
	}{
		{opts.MaxJWSBytes, &policy.JWSBytes},
		{opts.MaxCSRDERBytes, &policy.CSRDERBytes},
		{opts.MaxCertificateDERBytes, &policy.CertificateDERBytes},
		{opts.MaxChainDERBytes, &policy.ChainDERBytes},
		{opts.MaxApplicationBytes, &policy.ApplicationBytes},
		{opts.MaxBodyBytes, &policy.BodyBytes},
		{opts.MaxResolutionBytes, &policy.ResolutionBytes},
		{opts.MaxResponseBytes, &policy.ResponseBytes},
		{opts.MaxHeaderBytes, &policy.HeaderBytes},
	} {
		if value.configured != nil {
			*value.target = *value.configured
		}
	}
	if opts.MaxCertificates != nil {
		policy.MaxCertificates = *opts.MaxCertificates
	}
	if opts.Lifetime != nil {
		policy.Lifetime = opts.Lifetime.Duration
	}
	if opts.ClockSkew != nil {
		policy.ClockSkew = opts.ClockSkew.Duration
	}
	return policy
}

// ValidateSLHProofOptions validates explicit policy fields before any proof-v1
// HTTP listener starts. It does not enable the protocol on a classic CA by itself.
func (c *Config) ValidateSLHProofOptions() error {
	if c == nil || c.AuthorityConfig == nil || c.AuthorityConfig.SLHProof == nil {
		return nil
	}
	opts := c.AuthorityConfig.SLHProof
	for _, field := range []*int64{
		opts.MaxJWSBytes,
		opts.MaxCSRDERBytes,
		opts.MaxCertificateDERBytes,
		opts.MaxChainDERBytes,
		opts.MaxApplicationBytes,
		opts.MaxBodyBytes,
		opts.MaxResolutionBytes,
		opts.MaxResponseBytes,
		opts.MaxHeaderBytes,
	} {
		if field != nil && (*field <= 0 || *field == math.MaxInt64) {
			return errors.New("authority.slhProof byte limits must be positive and finite")
		}
	}
	if opts.MaxCertificates != nil && *opts.MaxCertificates <= 0 {
		return errors.New("authority.slhProof maxCertificates must be positive")
	}
	if opts.Lifetime != nil && opts.Lifetime.Duration < time.Second {
		return errors.New("authority.slhProof lifetime must be at least one second")
	}
	if opts.ClockSkew != nil && opts.ClockSkew.Duration < 0 {
		return errors.New("authority.slhProof clockSkew cannot be negative")
	}
	policy := c.EffectiveSLHProofPolicy()
	if policy.ClockSkew >= policy.Lifetime {
		return errors.New("authority.slhProof clockSkew must be shorter than lifetime")
	}
	return nil
}
