// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// GenerationStore borrows two independent nosql handles. Their owner closes
// them only after all users have stopped. Only explicit administrative
// application may initialize local tables. No operation reopens a handle.
// File inspection callers supply read-only, existing-only handles;
// shared-store callers supply schema-validation-only handles.
type GenerationStore struct {
	pair   generationPair
	access generationAccess
}

type generationAccess uint8

const (
	generationInspect generationAccess = iota + 1
	generationUse
	generationAdmin
	generationInspectHeads
)

// OpenGenerationForInspection validates an existing coherent pair without any
// write. It refuses empty, historical, foreign or interrupted domains. Expired
// metadata remains inspectable; this does not authorize certificate acceptance.
func OpenGenerationForInspection(ctx context.Context, configuration, anchor database.DB,
	pin TrustInstancePin, maxPolicyBytes int,
) (*GenerationStore, error) {
	store, err := openGenerationHandles(ctx, configuration, anchor, pin, maxPolicyBytes)
	if err != nil {
		return nil, err
	}
	store.access = generationInspect
	if _, err := store.ReadGeneration(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	return store, nil
}

// OpenGenerationForUse opens a coherent existing pair for certificate users
// and explicitly requested acquisition of verified heads/CRLs. Opening does
// not write or repair anything. This handle cannot prepare or apply policies.
func OpenGenerationForUse(ctx context.Context, configuration, anchor database.DB,
	pin TrustInstancePin, maxPolicyBytes int,
) (*GenerationStore, error) {
	store, err := openGenerationHandles(ctx, configuration, anchor, pin, maxPolicyBytes)
	if err != nil {
		return nil, err
	}
	store.access = generationUse
	if err := store.checkCurrentCapacity(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	return store, nil
}

// Admit the configured policy's budget on both existing domains before a
// service can advance heads or CRLs. This checks schema and transport through
// nosql; it never widens a column or initializes a table. Historical heads
// outside the active log range remain part of the security-record budget.
func (store *GenerationStore) checkCurrentCapacity(ctx context.Context, now time.Time) error {
	before, current, document, err := store.currentDocument(ctx, now)
	if err != nil {
		return err
	}
	prepared := PreparedGeneration{
		pair: store.pair, before: before, security: current.security,
	}
	if err := prepared.configureLimits(document); err != nil {
		return err
	}
	if err := prepared.checkCapacity(); err != nil {
		return err
	}
	return ctx.Err()
}

// OpenGenerationForUpdate inspects domains for explicit administrative use.
// Empty domains are only for a new instance. Opening never creates schema;
// ApplyGeneration may create missing local tables in its transaction. Shared
// schema must be prepared separately before ApplyGeneration. A
// configuration without its anchor is refused, not adopted or reset.
func OpenGenerationForUpdate(ctx context.Context, configuration, anchor database.DB,
	pin TrustInstancePin, maxPolicyBytes int,
) (*GenerationStore, error) {
	return openGenerationHandles(ctx, configuration, anchor, pin, maxPolicyBytes)
}

func openGenerationHandles(ctx context.Context, configuration, anchor database.DB,
	pin TrustInstancePin, maxPolicyBytes int,
) (*GenerationStore, error) {
	identity, err := pin.Identity()
	if err != nil {
		return nil, err
	}
	config, configOK := configuration.(generationDatabase)
	anchorDB, anchorOK := anchor.(generationDatabase)
	if !configOK || !anchorOK {
		return nil, ErrState
	}
	// The bootstrap inspector has no approved policy yet. It bounds the
	// serialized record by the format ceiling, decodes its actual shape, then
	// checks the active/candidate policy's own smaller budget. Schema/transport
	// requirements are based on that policy, not on reserving 65535 heads.
	store := &GenerationStore{access: generationAdmin, pair: generationPair{
		configuration: generationDomain{db: config, identity: identity, role: generationConfiguration,
			maxPolicy: maxPolicyBytes, limits: generationRecordLimits{MaxHeads: 1}, readSecurityBytes: database.MaxBoundedGetValueBytes},
		anchor: generationDomain{db: anchorDB, identity: identity, role: generationAnchor,
			maxPolicy: maxPolicyBytes, limits: generationRecordLimits{MaxHeads: 1}, readSecurityBytes: database.MaxBoundedGetValueBytes},
	}}
	if _, err := store.pair.capture(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

// GenerationSnapshot is an owned inspection result. It is not a verified
// certificate handle and cannot be installed without an independent approval.
type GenerationSnapshot struct {
	Version  uint64
	Digest   [32]byte
	Document TrustGenerationV1
}

// ReadGeneration reads one coherent generation and checks its policy/security
// bindings. It performs no repair or freshness substitution and no network I/O.
func (store *GenerationStore) ReadGeneration(ctx context.Context, now time.Time) (GenerationSnapshot, error) {
	if store == nil || now.IsZero() {
		return GenerationSnapshot{}, ErrState
	}
	captured, err := store.pair.capture(ctx)
	if err != nil {
		return GenerationSnapshot{}, err
	}
	current, err := captured.current()
	if err != nil {
		return GenerationSnapshot{}, err
	}
	document, err := DecodeTrustGenerationV1(current.policy.Payload, now, store.pair.configuration.maxPolicy)
	if err != nil {
		return GenerationSnapshot{}, err
	}
	if err := document.matchesSecurity(current.security); err != nil {
		return GenerationSnapshot{}, err
	}
	return GenerationSnapshot{Version: current.policy.Version, Digest: current.policy.Digest, Document: document}, nil
}

// PrepareLocalGeneration checks independent approval, destination floors and
// every retained subtree against the current document's complete quorum. It
// performs no writes. Even an unchanged root requires the new policy's proof.
// Empty urgent replacement needs no checkpoint or fresh CRL. now is the
// trusted operator's UTC evaluation time, not a time supplied by the document.
func (store *GenerationStore) PrepareLocalGeneration(ctx context.Context, payload []byte,
	approval TrustTransitionApproval, evidence []byte, now time.Time,
) (*PreparedGeneration, error) {
	return store.prepare(ctx, payload, approval, evidence, now,
		generationAssurance{Mode: generationValidationLocal}, generationProofsLocal)
}

// GenerationApplication distinguishes a new installation from completion of
// metadata already anchored, or a pair that needed no write.
type GenerationApplication uint8

const (
	GenerationInstalled GenerationApplication = iota + 1
	GenerationMetadataCompleted
	GenerationAlreadyConsistent
)

type GenerationApplyResult struct {
	Version     uint64
	Digest      [32]byte
	Application GenerationApplication
}

// ApplyGeneration publishes only an opaque preparation created by this owner.
// It never retries, revalidates by assertion or performs PKI
// effects. Errors retain any original nosql/cancellation cause. On an uncertain
// outcome inspect the pair; ordinary readers do not finish its installation.
// Missing local tables are created atomically with their records; shared
// stores must already have the administratively prepared schema.
func (store *GenerationStore) ApplyGeneration(ctx context.Context, prepared *PreparedGeneration, now time.Time) (GenerationApplyResult, error) {
	if store == nil || store.access != generationAdmin || prepared == nil || prepared.owner != store || ctx == nil || now.IsZero() {
		return GenerationApplyResult{}, ErrState
	}
	if err := ctx.Err(); err != nil {
		return GenerationApplyResult{}, err
	}
	result := GenerationApplyResult{Version: prepared.security.Version, Digest: prepared.security.Digest}
	switch prepared.kind {
	case generationAlreadyCurrent:
		observed, err := store.pair.capture(ctx)
		if err != nil {
			return GenerationApplyResult{}, err
		}
		if !equalGenerationRaw(observed.configuration, prepared.before.configuration) || !equalGenerationRaw(observed.anchor, prepared.before.anchor) {
			return GenerationApplyResult{}, ErrPreparationStale
		}
		result.Application = GenerationAlreadyConsistent
		return result, nil
	case generationComplete:
		result.Application = GenerationMetadataCompleted
	case generationReplace:
		if !now.Before(time.Unix(prepared.expires, 0)) {
			return GenerationApplyResult{}, ErrState
		}
		result.Application = GenerationInstalled
	default:
		return GenerationApplyResult{}, ErrState
	}
	if err := prepared.checkCapacity(); err != nil {
		return GenerationApplyResult{}, err
	}
	pair := prepared.pair
	pair.configuration.createMissingTable = true
	pair.anchor.createMissingTable = true
	if err := pair.publish(ctx, prepared.before, prepared.security, prepared.payload); err != nil {
		return GenerationApplyResult{}, err
	}
	return result, nil
}

func (prepared *PreparedGeneration) checkCapacity() error {
	for _, domain := range []generationDomain{prepared.pair.configuration, prepared.pair.anchor} {
		securityBytes, err := domain.limits.maxBytes()
		if err != nil {
			return err
		}
		policyBytes := 40
		if domain.role == generationConfiguration {
			policyBytes += domain.maxPolicy
		}
		if err := nosql.CheckValueCapacity(domain.db, generationTable, max(policyBytes, securityBytes)); err != nil {
			return err
		}
	}
	return nil
}

func (document TrustGenerationV1) matchesSecurity(security generationSecurity) error {
	identity, err := document.Instance.Identity()
	if err != nil || identity != security.Identity || document.PolicyVersion != security.Version ||
		document.Validation.Mode == "local" && security.Assurance.Mode != generationValidationLocal ||
		document.Validation.Mode == "delegated" && security.Assurance.Mode != generationValidationDelegated ||
		document.Revocation == "crl" && security.Revocation != generationRevocationCRL ||
		document.Revocation == "not-required" && security.Revocation != generationRevocationNotRequired {
		return ErrState
	}
	ranges, err := document.serialRanges()
	if err != nil || len(ranges) != len(security.Ranges) {
		return ErrState
	}
	for i, interval := range ranges {
		var end [9]byte
		interval.End.FillBytes(end[:])
		if interval.Start.Uint64() != security.Ranges[i].Start || end != security.Ranges[i].End {
			return ErrState
		}
	}
	headIndex := 0
	for _, log := range document.Logs {
		if len(log.Retained) == 0 {
			continue
		}
		for headIndex < len(security.Heads) && security.Heads[headIndex].Log < log.Number {
			headIndex++
		}
		if headIndex == len(security.Heads) || security.Heads[headIndex].Log != log.Number ||
			security.Heads[headIndex].Size < log.Retained[len(log.Retained)-1].Size {
			return ErrState
		}
	}
	prepared := PreparedGeneration{security: security}
	return prepared.configureLimits(document)
}
