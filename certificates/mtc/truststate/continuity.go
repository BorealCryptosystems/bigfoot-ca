// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"errors"
	"slices"
	"time"
)

// ContinuityPolicy is part of the canonical, independently approved generation.
// Sources identify target providers, in preference order. No cross-source retry
// is implicit. Only local generation approval can grant installation rights.
type ContinuityPolicy struct {
	Sources               []string
	AllowBootstrap        bool
	AllowOlderCertificate bool
	// Omission and explicit false both deny the exception. Preserve the
	// exact signed representation of pre-existing policies.
	AllowConflictCertificate *bool `json:"allowConflictCertificate,omitempty"`
	MaxAgeSeconds            int
	FutureSkewSeconds        int
}

var (
	ErrHeadAdvanced    = errors.New("HEAD_ADVANCED: application validation failed after checkpoint commitment")
	ErrDivergence      = errors.New("CHECKPOINT_DIVERGENCE")
	ErrContinuityProof = errors.New("CONTINUITY_PROOF_INSUFFICIENT")
	ErrOlderCheckpoint = errors.New("OLDER_CHECKPOINT")
	ErrRetention       = errors.New("CONTINUITY_RETENTION_INSUFFICIENT")
)

// PermitsConflictCertificate reports only the local policy setting.
// The decision additionally requires an intact conflict and fresh proofs.
func (p *ContinuityPolicy) PermitsConflictCertificate() bool {
	return p != nil && p.AllowConflictCertificate != nil && *p.AllowConflictCertificate
}

func (d TrustGenerationV1) AllowsSource(source string) bool {
	if d.Continuity == nil {
		return d.Distribution == source
	}
	return slices.Contains(d.Continuity.Sources, source)
}

func (d TrustGenerationV1) validateSources() error {
	p := d.Continuity
	if p == nil {
		if d.Distribution == "ldp-amendment-v3" {
			return ErrState
		}
		return nil
	}
	if len(p.Sources) == 0 || len(p.Sources) > 5 || p.Sources[0] != d.Distribution || p.MaxAgeSeconds <= 0 || p.MaxAgeSeconds > 86400 || p.FutureSkewSeconds < 0 || p.FutureSkewSeconds > 3600 {
		return ErrState
	}
	for i, s := range p.Sources {
		if slices.Contains(p.Sources[:i], s) {
			return ErrState
		}
		switch s {
		case "files":
			if d.Validation.Mode != "local" {
				return ErrState
			}
		case "trusted-update":
			if d.Validation.Mode != "delegated" {
				return ErrState
			}
		case "ldp-amendment-v3", "c2sp-private", "c2sp-public":
		default:
			return ErrState
		}
	}
	if d.Validation.Mode == "delegated" && !d.AllowsSource("trusted-update") {
		return ErrState
	}
	return nil
}

func (d TrustGenerationV1) freshness(source string) generationCheckpointFreshness {
	p := d.Continuity
	if p == nil {
		return generationCheckpointFreshness{}
	}
	age, skew := p.MaxAgeSeconds, p.FutureSkewSeconds
	if source == "ldp-amendment-v3" && d.LDP != nil {
		age = min(age, d.LDP.MaxCheckpointAgeSeconds)
		skew = min(skew, d.LDP.MaxFutureSkewSeconds)
	}
	return generationCheckpointFreshness{maxAge: time.Duration(age) * time.Second, futureSkew: time.Duration(skew) * time.Second}
}
