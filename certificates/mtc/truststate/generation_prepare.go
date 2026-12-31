// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sort"
	"time"
)

// TrustTransitionApproval comes from the operator independently of the
// downloaded document. A digest approves its entire policy, not just a version.
// Local validation requires no service identity. Delegated validation also
// pins the verified TLS peer's SPKI and the document's origin and role.
type TrustTransitionApproval struct {
	PolicyVersion uint64
	Digest        [32]byte
	Validation    GenerationValidation
	ServiceSPKI   [32]byte
}

// GenerationEvidenceV1 is bounded public proof material for one exact policy.
// It contains no trust anchors or approval and is never stored as provenance.
type GenerationEvidenceV1 struct {
	FormatVersion uint8
	Instance      [32]byte
	PolicyVersion uint64
	Digest        [32]byte
	Logs          []GenerationLogEvidence
}

type generationPreparationKind uint8

const (
	generationReplace generationPreparationKind = iota + 1
	generationComplete
	generationAlreadyCurrent
)

type generationProofValidation uint8

const (
	generationProofsLocal generationProofValidation = iota + 1
	generationProofsDelegated
)

// PreparedGeneration owns the policy, validated security state and exact
// destination observations. Its zero value is unusable. There is no public
// constructor accepting a caller assertion that roots have been validated.
type PreparedGeneration struct {
	owner    *GenerationStore
	pair     generationPair
	before   capturedGenerationPair
	security generationSecurity
	payload  []byte
	expires  int64
	window   *generationTimeWindow
	kind     generationPreparationKind
}

func checkGenerationApproval(document TrustGenerationV1, payload []byte, approval TrustTransitionApproval,
	identity [32]byte, assurance generationAssurance,
) error {
	actual, err := document.Instance.Identity()
	if err != nil || actual != identity || document.PolicyVersion != approval.PolicyVersion ||
		sha256.Sum256(payload) != approval.Digest || document.Validation != approval.Validation {
		return ErrState
	}
	switch document.Validation.Mode {
	case "local":
		if assurance != (generationAssurance{Mode: generationValidationLocal}) || approval.ServiceSPKI != ([32]byte{}) {
			return ErrState
		}
	case "delegated":
		if assurance.Mode != generationValidationDelegated || assurance.SPKI != approval.ServiceSPKI {
			return ErrState
		}
	default:
		return ErrState
	}
	return nil
}

func (store *GenerationStore) prepare(ctx context.Context, payload []byte, approval TrustTransitionApproval,
	evidenceBytes []byte, now time.Time, assurance generationAssurance,
	proofValidation generationProofValidation,
) (*PreparedGeneration, error) {
	if store == nil || store.access != generationAdmin || ctx == nil || now.IsZero() {
		return nil, ErrState
	}
	if proofValidation != generationProofsLocal && proofValidation != generationProofsDelegated ||
		proofValidation == generationProofsDelegated && assurance.Mode != generationValidationDelegated {
		return nil, ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Decode owns all variable data; subsequent caller mutations cannot alter
	// the approved document, captured state or installed security parameters.
	if len(payload) == 0 || len(payload) > store.pair.configuration.maxPolicy {
		return nil, ErrLimit
	}
	payload = bytes.Clone(payload)
	document, err := DecodeTrustGenerationV1(payload, now, store.pair.configuration.maxPolicy)
	if err != nil {
		return nil, err
	}
	if err := checkGenerationApproval(document, payload, approval, store.pair.anchor.identity, assurance); err != nil {
		return nil, err
	}
	before, err := store.pair.capture(ctx)
	if err != nil {
		return nil, err
	}
	var previous *generationSecurity
	var kind generationPreparationKind
	switch status := before.status.(type) {
	case generationEmpty:
		kind = generationReplace
	case generationCurrent:
		previous = &status.security
		kind = generationAlreadyCurrent
	case generationInterrupted:
		previous = &status.security
		kind = generationComplete
	default:
		return nil, ErrState
	}
	prepared := &PreparedGeneration{owner: store, pair: store.pair, before: before,
		payload: payload, expires: document.ExpiresAt, kind: kind}
	if previous != nil {
		if document.PolicyVersion < previous.Version {
			return nil, ErrRollback
		}
		if document.PolicyVersion == previous.Version {
			if approval.Digest != previous.Digest || assurance != previous.Assurance || len(evidenceBytes) != 0 {
				return nil, ErrRollback
			}
			prepared.security = *previous
			if err := document.matchesSecurity(*previous); err != nil {
				return nil, err
			}
			if err := prepared.configureLimits(document); err != nil {
				return nil, err
			}
			return prepared, nil
		}
	}
	if !now.Before(time.Unix(document.ExpiresAt, 0)) {
		return nil, ErrState
	}
	prepared.kind = generationReplace
	prepared.security = generationSecurity{Identity: store.pair.anchor.identity, Version: document.PolicyVersion,
		Digest: approval.Digest, Assurance: assurance, Revocation: generationRevocationNotRequired}
	if document.Revocation == "crl" {
		prepared.security.Revocation = generationRevocationCRL
	}
	if previous != nil {
		prepared.security.Heads = append([]generationHead(nil), previous.Heads...)
		if previous.CRL != nil {
			crl := *previous.CRL
			prepared.security.CRL = &crl
		}
	}
	ranges, err := document.serialRanges()
	if err != nil {
		return nil, err
	}
	for _, interval := range ranges {
		value := generationRange{Start: interval.Start.Uint64()}
		interval.End.FillBytes(value.End[:])
		prepared.security.Ranges = append(prepared.security.Ranges, value)
	}
	var evidence GenerationEvidenceV1
	if len(evidenceBytes) != 0 {
		if err := decodeCanonicalGenerationJSON(evidenceBytes, store.pair.configuration.maxPolicy, &evidence); err != nil {
			return nil, err
		}
		if evidence.FormatVersion != 1 || evidence.Instance != prepared.security.Identity ||
			evidence.PolicyVersion != document.PolicyVersion || evidence.Digest != approval.Digest ||
			len(evidence.Logs) > maxGenerationActiveLandmarks {
			return nil, ErrState
		}
	}
	if document.Continuity != nil && proofValidation == generationProofsDelegated && len(evidence.Logs) == 0 {
		return nil, ErrContinuityProof
	}
	used := 0
	if document.Resolution != nil {
		if previous == nil || proofValidation != generationProofsLocal || assurance.Mode != generationValidationLocal {
			return nil, ErrState
		}
		used, err = prepared.prepareRecovery(ctx, document, evidence.Logs, now)
		if err != nil {
			return nil, err
		}
	}
	for _, log := range document.Logs {
		if len(log.Retained) == 0 {
			continue
		}
		if used >= len(evidence.Logs) {
			return nil, ErrState
		}
		var old *generationHead
		index := sort.Search(len(prepared.security.Heads), func(i int) bool { return prepared.security.Heads[i].Log >= log.Number })
		if index < len(prepared.security.Heads) && prepared.security.Heads[index].Log == log.Number {
			old = &prepared.security.Heads[index]
		}
		var freshness *generationCheckpointFreshness
		if document.Continuity != nil {
			if !document.AllowsSource("files") && !document.AllowsSource("trusted-update") || evidence.Logs[used].LDP != nil {
				return nil, ErrState
			}
			f := document.freshness(document.Distribution)
			freshness = &f
		}
		// Invalid subtree material or a previously frozen log cannot
		// conceal an authenticated fork in a policy update.
		if old != nil && freshness != nil && evidence.Logs[used].Number == log.Number {
			opinion := evidence.Logs[used]
			if c, found := old.conflictsWith(opinion, GenerationHead{}); found {
				// This writes an alarm against the installed head. An uncommitted
				// change cannot authorize a new view or hide one that is already
				// authentic. No part of the proposed update is accepted here.
				source := "files"
				if assurance.Mode == generationValidationDelegated {
					source = "trusted-update"
				}
				current, err := prepared.installedTargetPolicy(source, now)
				if err != nil {
					return nil, err
				}
				if current.Validation != document.Validation {
					return nil, ErrState
				}
				prior := current.freshness(source)
				if err := authenticateGenerationTarget(ctx, current, opinion, now, &prior); err != nil {
					return nil, err
				}
				view := GenerationVerifier{store: store, security: *previous, log: log.Number}
				return nil, view.preserveConflict(ctx, c, nil)
			}
		}
		head, err := verifyGenerationLogEvidenceAt(ctx, document, log, evidence.Logs[used], old, now,
			proofValidation == generationProofsDelegated, freshness)
		if err != nil {
			return nil, err
		}
		if freshness != nil {
			if prepared.window == nil {
				prepared.window = &generationTimeWindow{end: time.Unix(document.ExpiresAt, 0)}
			}
			prepared.window.limitStart(freshness.starts)
			prepared.window.limitEnd(freshness.expires)
			for _, r := range log.Retained {
				prepared.window.limitEnd(time.Unix(r.ExpiresAt, 0))
			}
		}
		if old != nil {
			prepared.security.Heads[index] = head
		} else {
			prepared.security.Heads = append(prepared.security.Heads, generationHead{})
			copy(prepared.security.Heads[index+1:], prepared.security.Heads[index:])
			prepared.security.Heads[index] = head
		}
		used++
	}
	if used != len(evidence.Logs) {
		return nil, ErrState
	}
	if err := prepared.configureLimits(document); err != nil {
		return nil, err
	}
	if previous != nil {
		if err := approvedGenerationFloor(*previous, prepared.security, prepared.pair.anchor.limits, document.Resolution); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return prepared, nil
}

func (document TrustGenerationV1) recordLimits(retained []generationHead) generationRecordLimits {
	heads := int(document.LogRange.Last) - int(document.LogRange.First) + 1
	for _, head := range retained {
		if head.Log < document.LogRange.First || head.Log > document.LogRange.Last {
			heads++
		}
	}
	return generationRecordLimits{MaxHeads: heads, MaxRanges: document.MaxRevokedRanges}
}

func (prepared *PreparedGeneration) configureLimits(document TrustGenerationV1) error {
	limits := document.recordLimits(prepared.security.Heads)
	reserve := 0
	if document.Continuity != nil {
		var err error
		reserve, err = limits.viewCapacity(prepared.security.Heads)
		if err != nil {
			return err
		}
	}
	encoded, err := encodeGenerationSecurity(prepared.security, limits)
	if err != nil {
		return err
	}
	for _, domain := range []*generationDomain{&prepared.pair.configuration, &prepared.pair.anchor} {
		domain.limits = limits
		domain.resolution = document.Resolution
		// The independent old representation may be larger than the newly
		// approved coalesced one. The absolute format ceiling still applies.
		domain.readSecurityBytes = max(reserve, len(encoded), len(prepared.before.configuration[generationSecurityField]),
			len(prepared.before.anchor[generationSecurityField]))
	}
	return nil
}

// Read the authenticated policy from the same pair as the captured head.
// A delegated update must also come from the currently approved peer.
func (p *PreparedGeneration) installedTargetPolicy(source string, now time.Time) (TrustGenerationV1, error) {
	base, err := p.before.current()
	if err != nil {
		return TrustGenerationV1{}, err
	}
	d, err := DecodeTrustGenerationV1(base.policy.Payload, now, p.pair.configuration.maxPolicy)
	if err != nil || d.matchesSecurity(base.security) != nil || d.Continuity == nil || !d.AllowsSource(source) || !now.Before(time.Unix(d.ExpiresAt, 0)) {
		return TrustGenerationV1{}, ErrState
	}
	if source == "trusted-update" && base.security.Assurance != p.security.Assurance {
		return TrustGenerationV1{}, ErrState
	}
	return d, nil
}
