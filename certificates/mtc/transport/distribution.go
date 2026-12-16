// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
)

// DistributionLimits bounds every private C2SP read. The caller configures
// TLS verification, HTTP deadlines and listener scope separately.
type DistributionLimits struct {
	MaxResponseBytes   int
	MaxConcurrent      int
	MaxActiveLandmarks int
}

// NewPrivateC2SPDistributionHandler serves one log under /<log number>/.
// It creates no listener. Every request needs a verified client certificate
// whose exact DER fingerprint is explicitly listed for this log. No request
// is redirected, including malformed tile paths.
func NewPrivateC2SPDistributionHandler(replica *mirror.Replica,
	journal *ledger.Journal, caID []byte, logNumber uint16,
	readers [][32]byte, limits DistributionLimits,
) (http.Handler, error) {
	if replica == nil || journal == nil || logNumber == 0 ||
		len(readers) == 0 || limits.MaxResponseBytes <= 0 ||
		limits.MaxConcurrent <= 0 || limits.MaxActiveLandmarks <= 0 {
		return nil, errInput
	}
	origin, err := certificate.LogOrigin(caID, logNumber)
	if err != nil {
		return nil, errInput
	}
	replicaOrigin, _, _ := replica.Identity()
	journalState, err := journal.State()
	if err != nil || replicaOrigin != origin || journalState.Origin != origin {
		return nil, errInput
	}
	allowed := make(map[[32]byte]struct{}, len(readers))
	for _, reader := range readers {
		if reader == [32]byte{} {
			return nil, errInput
		}
		if _, exists := allowed[reader]; exists {
			return nil, errInput
		}
		allowed[reader] = struct{}{}
	}
	semaphore := make(chan struct{}, limits.MaxConcurrent)
	prefix := "/" + strconv.FormatUint(uint64(logNumber), 10) + "/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		if _, ok := allowed[fingerprint]; !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
			r.URL.EscapedPath() != r.URL.Path ||
			path.Clean(r.URL.Path) != r.URL.Path ||
			!strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		published, err := journal.Published()
		replicaState, replicaErr := replica.State()
		if err != nil || replicaErr != nil || published != replicaState {
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, prefix)
		var data []byte
		var contentType string
		switch {
		case resource == "checkpoint":
			data, err = replica.CheckpointNote()
			contentType = "text/plain; charset=utf-8"
		case resource == "landmarks":
			var latest uint64
			var active []ledger.Landmark
			now := time.Now()
			latest, active, err = journal.ActiveLandmarks(now,
				limits.MaxActiveLandmarks)
			if err == nil && len(active) > 0 && active[0].Size > published.Size {
				err = errInput
			}
			if err == nil {
				data, err = ledger.MarshalActiveLandmarks(latest, active, now)
			}
			contentType = "text/plain; charset=utf-8"
		case strings.HasPrefix(resource, "tile/"):
			data, err = distributionTile(replica,
				strings.TrimPrefix(resource, "tile/"), limits.MaxResponseBytes)
			contentType = "application/octet-stream"
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if len(data) > limits.MaxResponseBytes {
			http.Error(w, "response too large",
				http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write(data)
	}), nil
}

type distributionTileSource interface {
	Tile(level uint8, index uint64, width uint16) ([]byte, error)
	EntryBundleLimited(index uint64, width uint16, maxBytes int) ([]byte, error)
}

func distributionTile(replica distributionTileSource, resource string,
	maxBytes int,
) ([]byte, error) {
	parts := strings.Split(resource, "/")
	if len(parts) < 2 {
		return nil, errInput
	}
	if parts[0] == "entries" {
		index, width, ok := parseTileIndex(parts[1:])
		if !ok {
			return nil, errInput
		}
		return replica.EntryBundleLimited(index, width, maxBytes)
	}
	level, ok := canonicalUint(parts[0])
	if !ok || level > 5 {
		return nil, errInput
	}
	index, width, ok := parseTileIndex(parts[1:])
	if !ok {
		return nil, errInput
	}
	if uint64(width)*32 > uint64(maxBytes) {
		return nil, errInput
	}
	return replica.Tile(uint8(level), index, width)
}
