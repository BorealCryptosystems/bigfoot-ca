// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// PublicFamilyOptions controls one CA listener. MaxEntriesPerLog bounds new
// entry checks on each of the at most two journals selected per promotion pass
// (current first, then one closed log). Limits are shared by all HTTP requests.
// PrefixPath is an empty or canonical absolute URL path without a trailing '/'.
// LDPEnabled enables the existing LDP resource and current-head refresh only.
type PublicFamilyOptions struct {
	Limits            DistributionLimits
	MaxEntriesPerLog  int
	MaxCheckpointAge  time.Duration
	PromotionInterval time.Duration
	PrefixPath        string
	LDPEnabled        bool
}

// PublicFamilyDistribution retains only the current log's refresh state.
// Historical reads reconstruct an authenticated snapshot from nosql without
// any signing, RPC, mutation, per-log cache or background task.
type PublicFamilyDistribution struct {
	family       *ledger.NoSQLFamily
	selectSource func(context.Context, uint16) (PrivateDistribution, error)
	options      PublicFamilyOptions
	semaphore    chan struct{}
	promoteMu    sync.Mutex
	current      *PublicDistribution
}

// NewPublicFamilyDistribution requires a read-only selector for existing
// local journals in family. The selector must preserve historical mirror keys
// and the owner's identity checks. Caller-owned stores must outlive this object.
// Shared-store publication is refused until its separate confirmation is wired.
func NewPublicFamilyDistribution(ctx context.Context, family *ledger.NoSQLFamily,
	selectSource func(context.Context, uint16) (PrivateDistribution, error), options PublicFamilyOptions,
) (*PublicFamilyDistribution, error) {
	if ctx == nil || family == nil || selectSource == nil || options.MaxEntriesPerLog <= 0 ||
		options.PromotionInterval <= 0 {
		return nil, errInput
	}
	p := &PublicFamilyDistribution{
		family:       family,
		selectSource: selectSource,
		options:      options,
	}
	if _, err := p.selected(ctx, 1); err != nil {
		return nil, err
	}
	p.semaphore = make(chan struct{}, options.Limits.MaxConcurrent)
	return p, nil
}

func (p *PublicFamilyDistribution) selected(ctx context.Context, number uint16) (*PublicDistribution, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, current, err := p.family.Current(ctx)
	if err != nil || number == 0 || number > current {
		return nil, errors.Join(errInput, err)
	}
	source, err := p.selectSource(ctx, number)
	if err != nil {
		return nil, err
	}
	if source.LogNumber != number || nilDistributionStore(source.Journal) || source.Journal.FencedCheckpointsReady() {
		return nil, errInput
	}
	journal, ok := source.Journal.(*ledger.NoSQLJournal)
	if !ok {
		return nil, errInput
	}
	if err := p.family.CheckJournal(ctx, journal); err != nil {
		return nil, err
	}
	source.Limits = p.options.Limits
	selected, err := NewPublicDistribution(source, p.options.MaxCheckpointAge, p.options.PrefixPath)
	if err != nil {
		return nil, err
	}
	selected.LDPEnabled = p.options.LDPEnabled
	selected.PromotionInterval = p.options.PromotionInterval
	return selected, nil
}

// Promote advances current publication, then at most one closed journal, even
// when the current refresh fails. The durable cursor avoids rescanning closed
// logs after restart. There are at most 2*MaxEntriesPerLog new entry reads per
// call. Failures preserve earlier public prefixes and never change freshness.
func (p *PublicFamilyDistribution) Promote(ctx context.Context) error {
	if p == nil || ctx == nil {
		return errInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.promoteMu.Lock()
	defer p.promoteMu.Unlock()
	_, number, err := p.family.Current(ctx)
	if err != nil {
		return err
	}
	if p.current == nil || p.current.Source.LogNumber != number {
		p.current, err = p.selected(ctx, number)
		if err != nil {
			return err
		}
	}
	_, currentErr := p.current.promoteLocalBounded(ctx, p.options.MaxEntriesPerLog, true)
	if currentErr != nil {
		currentErr = fmt.Errorf("publish current CA log %d: %w", number, currentErr)
	}
	through, err := p.family.PublicPromotionThrough(ctx)
	if err != nil {
		return errors.Join(currentErr, err)
	}
	if uint32(through)+1 >= uint32(number) {
		return currentErr
	}
	closed, err := p.selected(ctx, through+1)
	if err != nil {
		return errors.Join(currentErr, err)
	}
	done, err := closed.promoteLocalBounded(ctx, p.options.MaxEntriesPerLog, false)
	if err != nil {
		return errors.Join(currentErr, fmt.Errorf("publish closed CA log %d: %w", through+1, err))
	}
	if done {
		err = closed.Source.Journal.(localPublicStore).AdvanceFamilyPublicPromotion(ctx, through)
	}
	return errors.Join(currentErr, err)
}

// Handler serves canonical numeric journal paths. Only the existing LDP
// resource accepts a query. Authentication of stored checkpoints precedes
// response delivery; an absent or invalid promotion returns 503.
func (p *PublicFamilyDistribution) Handler() http.Handler {
	prefix := p.options.PrefixPath + "/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case p.semaphore <- struct{}{}:
			defer func() { <-p.semaphore }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet || r.URL.EscapedPath() != r.URL.Path ||
			path.Clean(r.URL.Path) != r.URL.Path || !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		numberText, resource, found := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/")
		if !found || resource == "" || len(numberText) > 5 || resource != "ldp" && r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		number, err := strconv.ParseUint(numberText, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != numberText {
			http.NotFound(w, r)
			return
		}
		selected, err := p.selected(r.Context(), uint16(number))
		if err == nil {
			_, _, err = selected.restoreLocalPublic(r.Context())
		}
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		selected.Handler().ServeHTTP(w, r)
	})
}
