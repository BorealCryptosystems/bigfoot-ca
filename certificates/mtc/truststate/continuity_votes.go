// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
)

// LDPObservation retains only a quorum-authenticated position, bound to
// the verifier that checked it. It grants no acceptance or freshness.
type LDPObservation struct {
	owner *GenerationVerifier
	head  GenerationHead
}

// ObserveLDPTarget compares replies within one retrieval. The caller keeps
// one opaque observation per size until this retrieval ends. A delayed
// response cannot expire a previously authenticated denial witness.
func (v *GenerationVerifier) ObserveLDPTarget(ctx context.Context, target ldp.Checkpoint, prior *LDPObservation) (*LDPObservation, error) {
	if v == nil || prior != nil && (prior.owner != v || prior.head.Size != target.Size) {
		return nil, ErrState
	}
	evidence := GenerationLogEvidence{Number: v.log, Size: target.Size, Root: target.Root, LDP: &target}
	if err := v.checkStatements(ctx, "ldp-amendment-v3", &evidence, nil, 0, 0, prior, time.Now().UTC()); err != nil {
		return nil, err
	}
	return &LDPObservation{owner: v, head: GenerationHead{Size: target.Size, Root: target.Root}}, nil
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
	return v.checkStatements(ctx, "ldp-amendment-v3", wrap(&target), wrap(first), 0, 0, nil, time.Now().UTC())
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
}

func (v *GenerationVerifier) DistributionObservation() DistributionObservation {
	return DistributionObservation{verifier: v, at: time.Now().UTC()}
}

func (o DistributionObservation) ObservedAt() time.Time { return o.at }

func (o DistributionObservation) Check(ctx context.Context, source string, target GenerationLogEvidence, first *GenerationLogEvidence, age, skew time.Duration) error {
	if o.at.IsZero() || source != "c2sp-public" && source != "c2sp-private" || age <= 0 || skew < 0 {
		return ErrState
	}
	return o.verifier.checkStatements(ctx, source, &target, first, age, skew, nil, o.at)
}
func (v *GenerationVerifier) checkStatements(ctx context.Context, source string, target, first *GenerationLogEvidence, age, skew time.Duration, prior *LDPObservation, observedAt time.Time) error {
	if v == nil || v.store == nil || v.store.access != generationUse && v.store.access != generationAdmin {
		return ErrState
	}
	for attempt := 0; ; attempt++ {
		err := v.checkTargets(ctx, source, target, first, age, skew, attempt, prior, observedAt)
		if !retryAdmission(err) || attempt+1 >= admissionAttempts {
			return err
		}
	}
}

// Authentication still runs on a frozen log so that a third signed
// root cannot disappear behind an earlier alarm. This path never admits
// a certificate or opens a normal verifier.
func (v *GenerationVerifier) checkTargets(ctx context.Context, source string, target, first *GenerationLogEvidence, age, skew time.Duration, attempt int, prior *LDPObservation, observedAt time.Time) error {
	now := time.Now().UTC()
	if err := v.validAt(now); err != nil {
		return err
	}
	before, current, d, err := v.store.currentDocument(ctx, now)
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
		f.maxAge = min(f.maxAge, age)
		f.futureSkew = min(f.futureSkew, skew)
	}
	check := func(c *GenerationLogEvidence) error {
		if c == nil || c.Number != v.log || (source == "ldp-amendment-v3") != (c.LDP != nil) {
			return ErrState
		}
		return authenticateGenerationTarget(ctx, d, *c, observedAt, &f)
	}
	if err := check(target); err != nil {
		return err
	}
	if prior != nil {
		first = &GenerationLogEvidence{Number: v.log, Size: prior.head.Size, Root: prior.head.Root}
	}
	checkFirst := func() error {
		if prior != nil {
			return nil
		}
		return check(first)
	}
	head := current.security.logState(v.log)
	pair, found := head.conflictsWith(*target, v.security.head(v.log))
	if found {
		err := v.reportConflict(ctx, before, current, d, pair, f, attempt)
		// A second independently authenticated opinion may supply a third
		// root at this size. Retain it even if H already exposed the fork.
		if first != nil && first.Size == target.Size && first.Root != pair.First && first.Root != pair.Second && checkFirst() == nil {
			err = errors.Join(err, v.preserveConflict(ctx, HeadConflict{Size: first.Size, First: target.Root, Second: first.Root}, nil))
		}
		return err
	}
	if first != nil && first.Size == target.Size && first.Root != target.Root {
		if err := checkFirst(); err != nil {
			return err
		}
		return v.reportConflict(ctx, before, current, d, HeadConflict{Size: target.Size, First: first.Root, Second: target.Root}, f, attempt)
	}
	if head.Conflict.Size != 0 {
		return ErrDivergence
	}
	return nil
}

func (s generationSecurity) logState(log uint16) generationHead {
	for _, h := range s.Heads {
		if h.Log == log {
			return h
		}
	}
	return generationHead{Log: log}
}

// A root in an existing pair needs no duplicate observation. A new root
// at any disputed size must be appended, even if H has another size.
func (h generationHead) conflictsWith(target GenerationLogEvidence, captured GenerationHead) (HeadConflict, bool) {
	c := HeadConflict{Size: target.Size, Second: target.Root}
	for _, v := range h.pairs() {
		if v.Size != target.Size {
			continue
		}
		if target.Root == v.First || target.Root == v.Second {
			return HeadConflict{}, false
		}
		c.First = v.First
	}
	if h.Size == target.Size && h.Root != target.Root {
		c.First = h.Root
		return c, true
	}
	if captured.Size == target.Size && captured.Root != target.Root {
		c.First = captured.Root
		return c, true
	}
	for _, v := range h.pairs() {
		if v.Size == target.Size {
			return c, true
		}
	}
	return HeadConflict{}, false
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

func (v *GenerationVerifier) observeFrozen(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, data []byte, mode admissionMode, age, skew time.Duration, attempt int) error {
	var p GenerationLiveEvidenceV1
	if d.Continuity == nil || decodeCanonicalGenerationJSON(data, v.store.pair.configuration.maxPolicy, &p) != nil ||
		p.FormatVersion != 1 || p.Instance != current.security.Identity || p.Digest != current.security.Digest ||
		p.PolicyVersion != current.security.Version || p.Log.Number != v.log || !d.AllowsSource(p.Source) ||
		(mode == admitReference) != (p.Source == "files") || (p.Source == "ldp-amendment-v3") != (p.Log.LDP != nil) {
		return ErrDivergence
	}
	c, found := current.security.logState(v.log).conflictsWith(p.Log, v.security.head(v.log))
	if !found {
		return ErrDivergence
	}
	f := d.freshness(p.Source)
	f.maxAge = min(f.maxAge, age)
	f.futureSkew = min(f.futureSkew, skew)
	if err := authenticateGenerationTarget(ctx, d, p.Log, time.Now().UTC(), &f); err != nil {
		return errors.Join(ErrDivergence, err)
	}
	return v.reportConflict(ctx, before, current, d, c, f, attempt)
}
