// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
)

const localRefreshPath = "/internal/mtc/mirror/public/refresh"

type localRefreshRequest struct {
	Version int
	State   checkpoint.State
	CA      cosign.Signature
}

type localRefresher interface {
	RefreshLocalCheckpoint(context.Context, checkpoint.State) (cosign.Signature, error)
}

type localInstaller interface {
	InstallLocalRefresh(context.Context, checkpoint.State, func()) error
}

type localTimes struct {
	ca     time.Time
	mirror time.Time
}

func (t localTimes) oldest() time.Time {
	if t.ca.Before(t.mirror) {
		return t.ca
	}
	return t.mirror
}

func (t localTimes) fresh(now time.Time, age time.Duration) bool {
	return age > 0 && !now.Before(t.ca) && !now.Before(t.mirror) && now.Sub(t.oldest()) <= age
}

// Reserve one poll and the timestamp quantization error. A sub-second poll
// must not repeatedly sign within the same representable second.
func (t localTimes) due(now time.Time, age, interval time.Duration) bool {
	target := max(time.Second, min(age/2, age-interval-time.Second))
	return now.Sub(t.oldest()) >= target
}

func (s PrivateDistribution) localTimes(note []byte, state checkpoint.State, now time.Time) (localTimes, error) {
	caName, err := certificate.Name(s.CAID)
	if err != nil {
		return localTimes{}, err
	}
	mirrorName, err := certificate.Name(s.MirrorID)
	if err != nil {
		return localTimes{}, err
	}
	a, ca, err := cosign.ParseCheckpointNote(note, state.Origin, caName, s.CAPublic)
	if err != nil || a != state {
		return localTimes{}, errInput
	}
	b, mirror, err := cosign.ParseCheckpointNote(note, state.Origin, mirrorName, s.MirrorPublic)
	if err != nil || b != state || caName == mirrorName || now.Unix() <= 0 ||
		min(ca.Timestamp, mirror.Timestamp) == 0 ||
		max(ca.Timestamp, mirror.Timestamp) > uint64(now.Unix()) {
		return localTimes{}, errInput
	}
	return localTimes{ca: time.Unix(int64(ca.Timestamp), 0), mirror: time.Unix(int64(mirror.Timestamp), 0)}, nil
}

// The original receipt is rechecked on every promotion. Same-tree polls
// retain the newer pair and never move its expiry by changing promotedAt.
func (p *PublicDistribution) promoteLocal(ctx context.Context, state checkpoint.State, note []byte, previous *publicSnapshot) error {
	now := time.Now()
	times, err := p.Source.localTimes(note, state, now)
	if err != nil {
		return fmt.Errorf("invalid original MTC signature or clock: %w", err)
	}
	if previous != nil && previous.state == state && previous.local != nil {
		times = *previous.local
		if now.Before(times.ca) || now.Before(times.mirror) {
			return errors.New("MTC signature is in the future")
		}
	} else if times.fresh(now, p.MaxCheckpointAge) {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.snapshot.Store(&publicSnapshot{
			state:      state,
			note:       note,
			promotedAt: now,
			local:      &times,
		})
	}
	if !times.due(now, p.MaxCheckpointAge, p.PromotionInterval) && times.fresh(now, p.MaxCheckpointAge) {
		return nil
	}
	if p.lastAttempt.Unix() == now.Unix() {
		return errors.New("MTC checkpoint refresh already attempted this second")
	}
	current, err := p.Source.Journal.Published()
	if err != nil || current != state {
		return errors.New("MTC publication advanced before refresh")
	}
	view, ok := p.Source.View.(localRefresher)
	installer, canInstall := p.Source.Journal.(localInstaller)
	if !ok || !canInstall {
		return errors.New("local MTC refresh unavailable")
	}
	p.lastAttempt = now
	ca, err := view.RefreshLocalCheckpoint(ctx, state)
	if err != nil {
		return fmt.Errorf("refresh MTC CA signature: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var reply signatureResponse
	status, err := p.Source.Mirror.RPC.call(ctx, http.MethodPost, localRefreshPath,
		localRefreshRequest{Version: rpcVersion, State: state, CA: ca}, &reply)
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		return errors.New("private MTC mirror does not support local checkpoint refresh")
	}
	if err != nil {
		return fmt.Errorf("refresh MTC mirror signature: %w", mirrorStatus(status, err))
	}
	if reply.Version != rpcVersion || !reply.Found || reply.State != state {
		return ErrRemote
	}
	_, next, err := checkpointNote(state, ca, reply.Signature, p.Source.CAPublic, p.Source.MirrorPublic)
	if err != nil {
		return err
	}
	verified, err := p.Source.localTimes(next, state, time.Now())
	if err != nil || verified.ca.Before(times.ca) || verified.mirror.Before(times.mirror) ||
		!verified.oldest().After(times.oldest()) || !verified.fresh(time.Now(), p.MaxCheckpointAge) {
		return errors.New("invalid, stale or regressing MTC refresh")
	}
	if len(next) > p.Source.Limits.MaxResponseBytes {
		return errInput
	}
	installed := false
	err = installer.InstallLocalRefresh(ctx, state, func() {
		now := time.Now()
		if verified.fresh(now, p.MaxCheckpointAge) {
			p.snapshot.Store(&publicSnapshot{
				state:      state,
				note:       next,
				promotedAt: now,
				local:      &verified,
			})
			installed = true
		}
	})
	if err != nil {
		return fmt.Errorf("MTC head changed during refresh: %w", err)
	}
	if !installed {
		return errors.New("MTC refresh expired during installation")
	}
	return nil
}
