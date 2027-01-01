// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
)

// LDPObservation retains only a quorum-authenticated position, bound to
// the verifier that checked it. It grants no acceptance or freshness.
type LDPObservation struct {
	owner *GenerationVerifier
	seen  *observations
}

// ObserveLDPTarget compares replies within one retrieval. The caller keeps
// the last opaque observation until this retrieval ends. A delayed
// response cannot expire a previously authenticated denial witness.
func (v *GenerationVerifier) ObserveLDPTarget(ctx context.Context, target ldp.Checkpoint, prior *LDPObservation) (*LDPObservation, error) {
	if v == nil || prior != nil && (prior.owner != v || prior.seen == nil) {
		return nil, ErrState
	}
	evidence := GenerationLogEvidence{Number: v.log, Size: target.Size, Root: target.Root, LDP: &target}
	batch := new(observations)
	if prior != nil {
		*batch = *prior.seen
		batch.views = slices.Clone(batch.views)
		batch.proofs = slices.Clone(batch.proofs)
	}
	err := v.checkStatements(ctx, "ldp-amendment-v3", &evidence, nil, 0, 0, batch, time.Now().UTC(), false)
	if err != nil {
		return nil, err
	}
	return &LDPObservation{owner: v, seen: batch}, nil
}

// CheckLDPTargets compares authenticated statements even when a branch
// supplied by one distributor is unusable. It can suspend, never promote.
// first is the other statement from this same attempt, when one exists.
func (v *GenerationVerifier) CheckLDPTargets(ctx context.Context, target ldp.Checkpoint, first *ldp.Checkpoint) error {
	wrap := func(c *ldp.Checkpoint) *GenerationLogEvidence {
		if c == nil || v == nil {
			return nil
		}
		return &GenerationLogEvidence{Number: v.log, Size: c.Size, Root: c.Root, LDP: c}
	}
	return v.checkStatements(ctx, "ldp-amendment-v3", wrap(&target), wrap(first), 0, 0, new(observations), time.Now().UTC(), false)
}

// CheckDistributionTargets authenticates C2SP opinions before fetching tiles.
// A mismatch of unsigned bytes or of publication age alone is not a fork.
func (v *GenerationVerifier) CheckDistributionTargets(ctx context.Context, source string, target GenerationLogEvidence, first *GenerationLogEvidence, age, skew time.Duration) error {
	return v.DistributionObservation().Check(ctx, source, target, first, age, skew)
}

// DistributionObservation binds the freshness of opinions in one response
// set to the local instant at which both notes were available. It can
// record a denial only. Acceptance always uses a separate current clock.
type DistributionObservation struct {
	verifier *GenerationVerifier
	at       time.Time
	seen     *observations
	mu       *sync.Mutex
}

func (v *GenerationVerifier) DistributionObservation() DistributionObservation {
	return DistributionObservation{verifier: v, at: time.Now().UTC(), seen: new(observations), mu: new(sync.Mutex)}
}

func (o DistributionObservation) ObservedAt() time.Time { return o.at }

func (o DistributionObservation) Check(ctx context.Context, source string, target GenerationLogEvidence, first *GenerationLogEvidence, age, skew time.Duration) error {
	if o.at.IsZero() || o.mu == nil || source != "c2sp-public" && source != "c2sp-private" || age <= 0 || skew < 0 {
		return ErrState
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.verifier.checkStatements(ctx, source, &target, first, age, skew, o.seen, o.at, false)
}

// Compare retains authenticated statements for this acquisition alone.
// It can suspend the log. A nil error does not grant any use of a target.
func (o DistributionObservation) Compare(ctx context.Context, source string, target GenerationLogEvidence, age, skew time.Duration) error {
	at := time.Now().UTC()
	if o.mu == nil || (source != "ldp-amendment-v3" && source != "c2sp-public" && source != "c2sp-private") {
		return ErrState
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if ctx == nil {
		return ErrState
	}
	err := o.verifier.checkStatements(context.WithoutCancel(ctx), source, &target, nil, age, skew, o.seen, at, true)
	return errors.Join(err, ctx.Err())
}

func (v *GenerationVerifier) checkStatements(ctx context.Context, source string, target, first *GenerationLogEvidence, age, skew time.Duration, batch *observations, at time.Time, comparison bool) error {
	if v == nil || v.store == nil || ctx == nil || target == nil || v.store.access != generationUse && v.store.access != generationAdmin {
		return ErrState
	}
	if err := v.validAt(at); err != nil {
		return err
	}
	before, current, d, err := v.store.currentDocument(ctx, at)
	if err != nil {
		return err
	}
	if err := v.checkBindings(current.security); err != nil {
		return err
	}
	if d.Continuity == nil || !d.AllowsSource(source) {
		return ErrState
	}
	f := d.freshness(source)
	if source != "ldp-amendment-v3" {
		if age <= 0 || skew < 0 {
			return ErrState
		}
		f.policyAge = f.maxAge
		f.maxAge = min(f.maxAge, age)
		f.futureSkew = min(f.futureSkew, skew)
	}
	var failed error
	for _, e := range []*GenerationLogEvidence{first, target} {
		if e == nil {
			continue
		}
		if e.Number != v.log || (source == "ldp-amendment-v3") != (e.LDP != nil) {
			failed = ErrState
			continue
		}
		if err := batch.auxiliary(ctx, d, *e, at, f); err != nil {
			failed = err
		}
		o, err := qualify(ctx, d, *e, at, f)
		if err != nil {
			failed = err
			continue
		}
		if err := batch.add(o, *e); err != nil {
			failed = err
		}
		f.starts, f.expires = o.window.starts, o.window.expires
		if !comparison && o.stale {
			failed = ErrState
			if e.LDP != nil {
				failed = ldp.ErrEncoding
			}
		}
	}
	h := current.security.logState(v.log)
	err = batch.compare(h, v.security.logState(v.log), func(c HeadConflict) error {
		return v.reportConflict(ctx, before, current, d, c, f, 0)
	})
	if err != nil {
		return err
	}
	if h.frozen() {
		return ErrDivergence
	}
	return failed
}

func (s generationSecurity) logState(log uint16) generationHead {
	for _, h := range s.Heads {
		if h.Log == log {
			return h
		}
	}
	return generationHead{Log: log}
}

const admissionAttempts = 3

var errAlarmPending = errors.New("authenticated checkpoint conflict observed but not recorded")

// Once both roots are authenticated, retry only the suspension. Comparing
// the target with a newer head would lose the evidence at the disputed
// size. The original validity window and the admission budget still apply.
func (v *GenerationVerifier) reportConflict(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, conflict HeadConflict, f generationCheckpointFreshness, attempt int) error {
	var previous error
	for {
		err := v.suspend(ctx, before, current, d, conflict, f)
		if errors.Is(err, ErrDivergence) {
			return err
		}
		if !retryAdmission(err) || attempt+1 >= admissionAttempts {
			return v.preserveConflict(ctx, conflict, errors.Join(previous, err))
		}
		previous = err
		attempt++
		before, current, d, err = v.store.currentDocument(ctx, time.Now().UTC())
		if err == nil {
			err = v.checkSecurity(current.security)
		}
		if err != nil {
			return v.preserveConflict(ctx, conflict, errors.Join(previous, err))
		}
	}
}

// Recording an authenticated fork is a denial, never an admission. Its
// evidence does not stop being a fork when the request ends or the voter
// expires. A changed authorization cannot erase either original root.
// Use the current pinned pair for the denial only. Never complete a torn
// publication here or repeat an operation whose commit is uncertain.
func (v *GenerationVerifier) preserveConflict(ctx context.Context, conflict HeadConflict, cause error) error {
	if errors.Is(cause, ErrGenerationIncomplete) || errors.Is(cause, ErrGenerationObservationFailed) {
		return errors.Join(ErrDivergence, errAlarmPending, cause)
	}
	recordCtx := context.WithoutCancel(ctx)
	for i := 0; i < admissionAttempts; i++ {
		before, current, d, err := v.store.currentDocument(recordCtx, time.Now().UTC())
		if err == nil {
			if current.security.Identity != v.security.Identity {
				return errors.Join(ErrDivergence, errAlarmPending, cause, ErrState)
			}
			err = v.suspend(recordCtx, before, current, d, conflict, generationCheckpointFreshness{})
		}
		if errors.Is(err, ErrDivergence) {
			return errors.Join(ErrDivergence, cause, ctx.Err())
		}
		cause = errors.Join(cause, err)
		if errors.Is(err, ErrGenerationIncomplete) || errors.Is(err, ErrGenerationObservationFailed) || !errors.Is(err, ErrPreparationStale) && !retryAdmission(err) {
			break
		}
	}
	return errors.Join(ErrDivergence, errAlarmPending, cause, ctx.Err())
}

func (v *GenerationVerifier) observeFrozen(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, data []byte, mode admissionMode, age, skew time.Duration, attempt int, received time.Time) error {
	var p GenerationLiveEvidenceV1
	if d.Continuity == nil || decodeCanonicalGenerationJSON(data, v.store.pair.configuration.maxPolicy, &p) != nil ||
		p.FormatVersion != 1 || p.Instance != current.security.Identity || p.Digest != current.security.Digest ||
		p.PolicyVersion != current.security.Version || p.Log.Number != v.log || !d.AllowsSource(p.Source) ||
		(mode == admitReference) != (p.Source == "files") || (p.Source == "ldp-amendment-v3") != (p.Log.LDP != nil) {
		return ErrDivergence
	}
	f := d.freshness(p.Source)
	f.policyAge = f.maxAge
	f.maxAge = min(f.maxAge, age)
	f.futureSkew = min(f.futureSkew, skew)
	return errors.Join(ErrDivergence, v.compareOne(ctx, before, current, d, p.Log, received, f, false, attempt))
}

// RecordFrozenCheckpoint compares a file submission with an already frozen
// log after reopening the store. It may extend the protected conflict record
// but never admits a checkpoint or returns a verifier. A frozen log always
// returns ErrDivergence, including when a new authenticated view is recorded.
func (store *GenerationStore) RecordFrozenCheckpoint(ctx context.Context, log uint16, crlDER, data []byte) error {
	if store == nil || (store.access != generationUse && store.access != generationAdmin) {
		return ErrState
	}
	now := time.Now().UTC()
	before, current, d, err := store.currentDocument(ctx, now)
	if err != nil {
		return err
	}
	if !current.security.logState(log).frozen() {
		return ErrHeadConflict
	}
	v, err := store.boundVerifier(current, d, log, crlDER, now)
	if err != nil {
		return errors.Join(ErrDivergence, err)
	}
	return v.observeFrozen(ctx, before, current, d, data, admitReference, 24*time.Hour, time.Hour, 0, now)
}
