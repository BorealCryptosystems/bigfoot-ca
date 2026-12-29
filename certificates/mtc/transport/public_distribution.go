// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

type publicSnapshot struct {
	state      checkpoint.State
	note       []byte
	promotedAt time.Time
	refresh    *confirmedRefresh
	local      *localTimes
}

// PublicDistribution serves an explicitly promoted local checkpoint and its
// immutable journal prefix. Refresh may perform the mirror RPC; anonymous GET
// requests never invoke a signer, remote service, or journal mutation.
type PublicDistribution struct {
	Source           PrivateDistribution
	MaxCheckpointAge time.Duration
	LDPEnabled       bool
	// PromotionInterval is the supervised cadence, fixed before serving.
	PromotionInterval time.Duration
	lastAttempt       time.Time
	snapshot          atomic.Pointer[publicSnapshot]
	promoteMu         sync.Mutex
	semaphore         chan struct{}
	prefix            string
}

func NewPublicDistribution(source PrivateDistribution,
	maxCheckpointAge time.Duration, prefixPath string,
) (*PublicDistribution, error) {
	if nilDistributionStore(source.Journal) ||
		nilDistributionStore(source.View) || source.Mirror.RPC == nil ||
		source.CAPublic == nil || source.MirrorPublic == nil ||
		source.LogNumber == 0 || source.Limits.MaxConcurrent <= 0 ||
		source.Limits.MaxResponseBytes <= 0 ||
		source.Limits.MaxActiveLandmarks <= 0 || maxCheckpointAge <= 0 ||
		prefixPath != "" && (path.Clean(prefixPath) != prefixPath ||
			!strings.HasPrefix(prefixPath, "/") ||
			strings.HasSuffix(prefixPath, "/")) {
		return nil, errors.New("public MTC distribution configuration is incomplete")
	}
	return &PublicDistribution{
		Source: source, MaxCheckpointAge: maxCheckpointAge,
		semaphore: make(chan struct{}, source.Limits.MaxConcurrent),
		prefix:    prefixPath + "/" + strconv.FormatUint(uint64(source.LogNumber), 10) + "/",
	}, nil
}

// Promote verifies both checkpoint signatures, the local root and every new
// entry before exposing a larger generation. A failed promotion retains the
// previous immutable prefix; fresh resources independently enforce their age.
func (public *PublicDistribution) Promote(ctx context.Context) error {
	if public == nil || ctx == nil {
		return errors.New("public MTC promotion is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	if public.Source.Journal.FencedCheckpointsReady() {
		return errors.New("public MTC promotion requires an effect claim")
	}
	state, note, err := public.Source.publishedCheckpoint()
	if err != nil {
		return err
	}
	previous := public.snapshot.Load()
	if previous != nil && (state.Size < previous.state.Size ||
		state.Size == previous.state.Size && state.Root != previous.state.Root) {
		return errors.New("public MTC checkpoint regressed or changed root")
	}
	start := uint64(0)
	if previous != nil {
		start = previous.state.Size
	}
	for index := start; index < state.Size; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := public.Source.Journal.Entry(index)
		if err != nil || len(entry) == 0 {
			return errors.New("public MTC entry is unavailable")
		}
	}
	if public.LDPEnabled {
		return public.promoteLocal(ctx, state, note, previous)
	}
	times, err := public.Source.localTimes(note, state, time.Now())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	public.snapshot.Store(&publicSnapshot{
		state: state, note: append([]byte(nil), note...),
		promotedAt: times.oldest(), local: &times,
	})
	return nil
}

// Handler exposes only canonical C2SP GET paths. It reads the locally
// promoted generation and never calls the private mirror RPC.
func (public *PublicDistribution) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case public.semaphore <- struct{}{}:
			defer func() { <-public.semaphore }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet ||
			r.URL.EscapedPath() != r.URL.Path ||
			path.Clean(r.URL.Path) != r.URL.Path ||
			!strings.HasPrefix(r.URL.Path, public.prefix) {
			http.NotFound(w, r)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, public.prefix)
		snapshot := public.snapshot.Load()
		// Immutable tiles are bounded by an authenticated published root.
		// They do not assert that this root is the latest observed tree.
		immutable := strings.HasPrefix(resource, "tile/")
		if snapshot == nil || !immutable && (time.Now().Before(snapshot.promotedAt) ||
			time.Since(snapshot.promotedAt) > public.MaxCheckpointAge ||
			snapshot.local != nil && !snapshot.local.fresh(time.Now(), public.MaxCheckpointAge)) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		if resource != "ldp" && r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		var data []byte
		var contentType, cacheControl string
		var err error
		switch {
		case resource == "checkpoint":
			data = snapshot.note
			contentType = "text/plain; charset=utf-8"
			cacheControl = "no-cache"
		case resource == "ldp" && public.LDPEnabled:
			raw := r.URL.RawQuery
			if strings.HasPrefix(raw, "v=") || strings.Contains(raw, "&v=") {
				request, parseErr := ldp.ParseRequestV2(raw)
				if parseErr != nil {
					http.Error(w, "invalid LDP v2 request", http.StatusBadRequest)
					return
				}
				data, err = public.ldpResponseV2(r.Context(), snapshot, request)
				if errors.Is(err, ldp.ErrServerBehind) {
					w.Header().Set("Cache-Control", "no-store")
					http.Error(w, ldp.ErrServerBehind.Error(), http.StatusServiceUnavailable)
					return
				}
			} else {
				interval, parseErr := ldp.ParseRequestRange(raw)
				if parseErr != nil {
					http.Error(w, "invalid LDP range", http.StatusBadRequest)
					return
				}
				data, err = public.ldpResponse(r.Context(), snapshot, interval)
			}
			contentType = "application/octet-stream"
			cacheControl = "no-store"
		case resource == "landmarks":
			var latest uint64
			var active []ledger.Landmark
			now := time.Now()
			latest, active, err = public.Source.Journal.ActiveLandmarks(now,
				public.Source.Limits.MaxActiveLandmarks)
			if err == nil {
				for _, landmark := range active {
					if landmark.Size > snapshot.state.Size {
						err = errors.New("unpublished landmark")
						break
					}
				}
			}
			if err == nil {
				data, err = ledger.MarshalActiveLandmarks(latest, active, now)
			}
			contentType = "text/plain; charset=utf-8"
			cacheControl = "no-cache"
		case strings.HasPrefix(resource, "tile/"):
			data, err = distributionTile(liveTileSource{
				journal:   public.Source.Journal,
				published: snapshot.state.Size,
			}, strings.TrimPrefix(resource, "tile/"),
				public.Source.Limits.MaxResponseBytes)
			contentType = "application/octet-stream"
			cacheControl = "public, max-age=31536000, immutable"
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil || len(data) > public.Source.Limits.MaxResponseBytes {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "resource unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", cacheControl)
		_, _ = w.Write(data)
	})
}
