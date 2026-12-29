// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// PublicMirrorReplica is the existing replica surface needed by distribution.
// A family implementation borrows one exact journal without a private signer.
type PublicMirrorReplica interface {
	Identity() (string, string, *mldsa.PublicKey)
	MirrorIdentity() (string, *mldsa.PublicKey)
	State() (checkpoint.State, error)
	FencedProtocol() (bool, error)
	CheckpointNote() ([]byte, error)
	PublicCheckpointNote() ([]byte, bool, error)
	HasEntry(uint64) bool
	VerifyPublicCandidate(checkpoint.Candidate) error
	PublicSnapshot() (effect.PublicSnapshot, bool, error)
	StorePublicSnapshotFenced(effect.PublicSnapshot) (effect.PublicSnapshot, []byte, error)
	LookupEffect([32]byte) (effect.Result, bool, error)
	publicMirrorTiles
}

// PublicMirrorDistribution serves a locally promoted prefix of the mirror's
// durable replica. It has no access to the private submission handler.
type PublicMirrorDistribution struct {
	Replica          PublicMirrorReplica
	MaxResponseBytes int
	MaxConcurrent    int
	MaxCheckpointAge time.Duration
	snapshot         atomic.Pointer[publicSnapshot]
	promoteMu        sync.Mutex
	semaphore        chan struct{}
	prefix           string
}

func NewPublicMirrorDistribution(replica PublicMirrorReplica, maxResponseBytes,
	maxConcurrent int, maxCheckpointAge time.Duration, prefixPath string,
) (*PublicMirrorDistribution, error) {
	if replica == nil || maxResponseBytes <= 0 || maxConcurrent <= 0 ||
		maxCheckpointAge <= 0 || prefixPath != "" &&
		(path.Clean(prefixPath) != prefixPath ||
			!strings.HasPrefix(prefixPath, "/") ||
			strings.HasSuffix(prefixPath, "/")) {
		return nil, errors.New("public MTC mirror configuration is incomplete")
	}
	origin, caName, caPublic := replica.Identity()
	mirrorName, mirrorPublic := replica.MirrorIdentity()
	if origin == "" || caName == "" || mirrorName == "" ||
		caPublic == nil || mirrorPublic == nil {
		return nil, errors.New("public MTC mirror identity is unavailable")
	}
	hash := sha256.Sum256([]byte(origin))
	return &PublicMirrorDistribution{
		Replica:          replica,
		MaxResponseBytes: maxResponseBytes,
		MaxConcurrent:    maxConcurrent,
		MaxCheckpointAge: maxCheckpointAge,
		semaphore:        make(chan struct{}, maxConcurrent),
		prefix:           prefixPath + "/" + hex.EncodeToString(hash[:]) + "/",
	}, nil
}

// Promote verifies both signatures and the exact local mirrored root before
// making a generation visible. A failed promotion retains the previous
// immutable prefix. Freshness still limits announcements of the checkpoint.
func (public *PublicMirrorDistribution) Promote(ctx context.Context) error {
	if public == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("public MTC mirror promotion is unavailable")
	}
	fenced, err := public.Replica.FencedProtocol()
	if err != nil {
		return err
	}
	if fenced {
		return errors.New("public MTC mirror promotion requires an effect claim")
	}
	public.promoteMu.Lock()
	defer public.promoteMu.Unlock()
	note, refreshed, err := public.Replica.PublicCheckpointNote()
	if err != nil {
		return err
	}
	origin, caName, caPublic := public.Replica.Identity()
	mirrorName, mirrorPublic := public.Replica.MirrorIdentity()
	state, ca, err := cosign.ParseCheckpointNote(note, origin, caName, caPublic)
	if err != nil {
		return err
	}
	mirrorState, mirror, err := cosign.ParseCheckpointNote(note, origin,
		mirrorName, mirrorPublic)
	if err != nil || mirrorState != state {
		return errors.New("public MTC mirror checkpoint signatures disagree")
	}
	current, err := public.Replica.State()
	if err != nil || current != state {
		return errors.New("public MTC mirror state changed during promotion")
	}
	previous := public.snapshot.Load()
	if previous != nil && (state.Size < previous.state.Size ||
		state.Size == previous.state.Size && state.Root != previous.state.Root) {
		return errors.New("public MTC mirror checkpoint regressed")
	}
	start := uint64(0)
	if previous != nil {
		start = previous.state.Size
	}
	for index := start; index < state.Size; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !public.Replica.HasEntry(index) {
			return errors.New("public MTC mirror entry prefix is unavailable")
		}
	}
	// Ordinary C2SP monitoring retains its promotion-based policy. A
	// refreshed LDP pair must also pass the mirror's signature age limit.
	var times *localTimes
	now := time.Now()
	if refreshed {
		times = &localTimes{ca: time.Unix(int64(ca.Timestamp), 0), mirror: time.Unix(int64(mirror.Timestamp), 0)}
		if !times.fresh(now, public.MaxCheckpointAge) {
			return errors.New("stale public MTC mirror refresh")
		}
		if previous != nil && previous.state == state && previous.local != nil {
			if times.ca.Before(previous.local.ca) || times.mirror.Before(previous.local.mirror) {
				return errors.New("public MTC mirror timestamps regressed")
			}
			if bytes.Equal(previous.note, note) {
				return nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	public.snapshot.Store(&publicSnapshot{
		local:      times,
		state:      state,
		note:       append([]byte(nil), note...),
		promotedAt: now,
	})
	return nil
}

type publicMirrorTiles interface {
	Tile(uint8, uint64, uint16) ([]byte, error)
	EntryBundleLimited(uint64, uint16, int) ([]byte, error)
}

type publicMirrorTileSource struct {
	replica publicMirrorTiles
	state   checkpoint.State
}

func (source publicMirrorTileSource) Tile(level uint8, index uint64,
	width uint16,
) ([]byte, error) {
	if level > 5 || width == 0 || width > 256 {
		return nil, errInput
	}
	span := uint64(1) << (8 * level)
	if index > (^uint64(0)/256)/span {
		return nil, errInput
	}
	base := index * 256 * span
	end := base + uint64(width)*span
	if end < base || end > source.state.Size {
		return nil, errInput
	}
	return source.replica.Tile(level, index, width)
}

func (source publicMirrorTileSource) EntryBundleLimited(index uint64,
	width uint16, maxBytes int,
) ([]byte, error) {
	if width == 0 || width > 256 || index > ^uint64(0)/256 {
		return nil, errInput
	}
	base := index * 256
	end := base + uint64(width)
	if end < base || end > source.state.Size {
		return nil, errInput
	}
	return source.replica.EntryBundleLimited(index, width, maxBytes)
}

// Handler exposes only GET resources from the promoted local generation.
func (public *PublicMirrorDistribution) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case public.semaphore <- struct{}{}:
			defer func() { <-public.semaphore }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
			r.URL.EscapedPath() != r.URL.Path ||
			path.Clean(r.URL.Path) != r.URL.Path ||
			!strings.HasPrefix(r.URL.Path, public.prefix) {
			http.NotFound(w, r)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, public.prefix)
		servePublicMirrorSnapshot(w, r, resource, public.Replica, public.snapshot.Load(),
			public.MaxResponseBytes, public.MaxCheckpointAge)
	})
}

// Both single-log and family routes use the same freshness, size and prefix
// checks. A family request supplies a read-only view and its durable snapshot.
func servePublicMirrorSnapshot(w http.ResponseWriter, r *http.Request, resource string,
	replica publicMirrorTiles, snapshot *publicSnapshot, maxBytes int, maxAge time.Duration,
) {
	// Tiles describe an already authenticated immutable prefix. Their
	// availability does not assert freshness of the current checkpoint.
	immutable := strings.HasPrefix(resource, "tile/")
	if snapshot == nil || !immutable && (time.Now().Before(snapshot.promotedAt) ||
		time.Since(snapshot.promotedAt) > maxAge ||
		snapshot.local != nil && !snapshot.local.fresh(time.Now(), maxAge)) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
		return
	}
	var data []byte
	var err error
	var contentType, cacheControl string
	switch {
	case resource == "checkpoint":
		data = snapshot.note
		contentType = "text/plain; charset=utf-8"
		cacheControl = "no-cache"
	case strings.HasPrefix(resource, "tile/"):
		data, err = distributionTile(publicMirrorTileSource{
			replica: replica,
			state:   snapshot.state,
		}, strings.TrimPrefix(resource, "tile/"), maxBytes)
		contentType = "application/octet-stream"
		cacheControl = "public, max-age=31536000, immutable"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil || len(data) > maxBytes {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "resource unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write(data)
}
