// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
)

// PublicMirrorFamilyDistribution shares one admission limit across all log
// addresses. It creates only request-local readers, not a cached engine or
// timer for each log. The family must outlive the handler and its promotions.
type PublicMirrorFamilyDistribution struct {
	family    *mirror.Family
	maxBytes  int
	maxAge    time.Duration
	semaphore chan struct{}
	prefix    string
}

// NewPublicMirrorFamilyDistribution exposes the existing C2SP public paths
// below prefixPath. Construction validates limits and the family; it does not
// publish, initialize logs, bind a socket or start a background task.
func NewPublicMirrorFamilyDistribution(family *mirror.Family, maxBytes, maxConcurrent int,
	maxAge time.Duration, prefixPath string,
) (*PublicMirrorFamilyDistribution, error) {
	if family == nil || maxBytes <= 0 || maxConcurrent <= 0 || maxAge <= 0 ||
		prefixPath != "" && (path.Clean(prefixPath) != prefixPath ||
			!strings.HasPrefix(prefixPath, "/") || strings.HasSuffix(prefixPath, "/")) {
		return nil, errors.New("public MTC mirror family configuration is incomplete")
	}
	if _, err := family.Reader(1); err != nil {
		return nil, err
	}
	return &PublicMirrorFamilyDistribution{
		family:    family,
		maxBytes:  maxBytes,
		maxAge:    maxAge,
		semaphore: make(chan struct{}, maxConcurrent),
		prefix:    prefixPath + "/",
	}, nil
}

// Promote verifies and persists local publication, preserving prior prefixes
// on failure. It is intended for the service's existing promotion timer.
func (public *PublicMirrorFamilyDistribution) Promote(ctx context.Context) error {
	if public == nil {
		return errors.New("public MTC mirror family is unavailable")
	}
	return public.family.PromotePublic(ctx, public.maxAge)
}

// Handler serves only canonical GET addresses. Every request is read-only,
// including after restart, and has no access to a private signing operation.
func (public *PublicMirrorFamilyDistribution) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case public.semaphore <- struct{}{}:
			defer func() { <-public.semaphore }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
			r.URL.EscapedPath() != r.URL.Path || path.Clean(r.URL.Path) != r.URL.Path ||
			!strings.HasPrefix(r.URL.Path, public.prefix) {
			http.NotFound(w, r)
			return
		}
		address, resource, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, public.prefix), "/")
		if !ok || len(address) != sha256.Size*2 || address != strings.ToLower(address) {
			http.NotFound(w, r)
			return
		}
		var hash [sha256.Size]byte
		if _, err := hex.Decode(hash[:], []byte(address)); err != nil {
			http.NotFound(w, r)
			return
		}
		reader, err := public.family.ReaderByOriginHash(hash)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		prefix, found, err := reader.PublicPrefix()
		if err != nil || !found {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		snapshot := &publicSnapshot{
			state:      prefix.State,
			note:       prefix.Note,
			promotedAt: prefix.PromotedAt,
		}
		if prefix.Refreshed {
			snapshot.local = &localTimes{ca: prefix.CATime, mirror: prefix.MirrorTime}
		}
		servePublicMirrorSnapshot(w, r, resource, reader, snapshot, public.maxBytes, public.maxAge)
	})
}
