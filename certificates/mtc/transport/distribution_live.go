// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// PrivateDistribution serves the CA's published journal after authenticating
// both checkpoint signatures. It is mounted only on a private mTLS
// listener; the ordinary ACME listener does not expose these resources.
type PrivateDistribution struct {
	Journal DistributionLog
	View    CheckpointView
	Mirror  MirrorClient
	// ConfirmedCheckpoint is required for a SQL-backed CA. It authorizes
	// exposure of exactly the checkpoint and prefix returned by Published.
	ConfirmedCheckpoint func() (checkpoint.State, bool, error)
	CAID                []byte
	MirrorID            []byte
	LogNumber           uint16
	CAPublic            *mldsa.PublicKey
	MirrorPublic        *mldsa.PublicKey
	Readers             [][32]byte
	Limits              DistributionLimits
}

// Handler requires a verified client chain and an explicitly allowed leaf.
// Local reads use the durably published note, independently of mirror uptime.
// Shared-store reads additionally require the exact confirmed checkpoint.
func (config PrivateDistribution) Handler() (http.Handler, error) {
	limits := config.Limits
	if nilDistributionStore(config.Journal) ||
		nilDistributionStore(config.View) || config.Mirror.RPC == nil ||
		config.CAPublic == nil || config.MirrorPublic == nil ||
		config.LogNumber == 0 || len(config.Readers) == 0 ||
		limits.MaxResponseBytes <= 0 || limits.MaxConcurrent <= 0 ||
		limits.MaxActiveLandmarks <= 0 {
		return nil, errInput
	}
	if config.Journal.FencedCheckpointsReady() &&
		config.ConfirmedCheckpoint == nil {
		return nil, errInput
	}
	origin, err := certificate.LogOrigin(config.CAID, config.LogNumber)
	if err != nil || origin != config.Mirror.Origin ||
		config.Mirror.PublicKey == nil ||
		!bytes.Equal(config.Mirror.PublicKey.Bytes(), config.MirrorPublic.Bytes()) {
		return nil, errInput
	}
	_, err = certificate.Name(config.CAID)
	if err != nil {
		return nil, errInput
	}
	_, err = certificate.Name(config.MirrorID)
	if err != nil {
		return nil, errInput
	}
	state, err := config.Journal.State()
	if err != nil || state.Origin != origin {
		return nil, errInput
	}
	allowed := make(map[[32]byte]struct{}, len(config.Readers))
	for _, reader := range config.Readers {
		if reader == [32]byte{} {
			return nil, errInput
		}
		if _, exists := allowed[reader]; exists {
			return nil, errInput
		}
		allowed[reader] = struct{}{}
	}
	semaphore := make(chan struct{}, limits.MaxConcurrent)
	prefix := "/" + strconv.FormatUint(uint64(config.LogNumber), 10) + "/"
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
		published, note, err := config.signedCheckpoint(r.Context())
		if err != nil {
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, prefix)
		var data []byte
		var contentType string
		switch {
		case resource == "checkpoint":
			data = note
			contentType = "text/plain; charset=utf-8"
		case resource == "landmarks":
			var latest uint64
			var active []ledger.Landmark
			now := time.Now()
			latest, active, err = config.Journal.ActiveLandmarks(now,
				limits.MaxActiveLandmarks)
			if err == nil {
				for _, landmark := range active {
					if landmark.Size > published.Size {
						err = errInput
						break
					}
				}
			}
			if err == nil {
				data, err = ledger.MarshalActiveLandmarks(latest, active, now)
			}
			contentType = "text/plain; charset=utf-8"
		case strings.HasPrefix(resource, "tile/"):
			data, err = distributionTile(liveTileSource{
				journal: config.Journal, published: published.Size,
			}, strings.TrimPrefix(resource, "tile/"), limits.MaxResponseBytes)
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
			http.Error(w, "response too large", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write(data)
	}), nil
}

func (config PrivateDistribution) signedCheckpoint(ctx context.Context) (
	checkpoint.State, []byte, error,
) {
	if ctx == nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	if err := ctx.Err(); err != nil {
		return checkpoint.State{}, nil, err
	}
	if !nilDistributionStore(config.Journal) && !config.Journal.FencedCheckpointsReady() {
		return config.publishedCheckpoint()
	}
	published, err := config.Journal.Published()
	if err != nil || published.Size == 0 {
		return checkpoint.State{}, nil, ErrRemote
	}
	if config.ConfirmedCheckpoint != nil {
		confirmed, found, confirmErr := config.ConfirmedCheckpoint()
		if confirmErr != nil || !found || confirmed != published {
			return checkpoint.State{}, nil, ErrRemote
		}
	} else if config.Journal.FencedCheckpointsReady() {
		return checkpoint.State{}, nil, ErrRemote
	}
	root, err := config.Journal.RootAt(published.Size)
	if err != nil || root != published.Root {
		return checkpoint.State{}, nil, ErrRemote
	}
	caState, caSignature, caFound, err := config.View.LatestSignature()
	if err != nil || !caFound || caState != published {
		return checkpoint.State{}, nil, ErrRemote
	}
	var remoteState checkpoint.State
	var mirrorSignature cosign.Signature
	var mirrorFound bool
	if config.Journal.FencedCheckpointsReady() {
		remoteState, mirrorSignature, mirrorFound, err =
			config.Mirror.LatestSignatureFenced(ctx)
	} else {
		remoteState, mirrorSignature, mirrorFound, err =
			config.Mirror.LatestSignature(ctx)
	}
	if err != nil || !mirrorFound || remoteState != published {
		return checkpoint.State{}, nil, ErrRemote
	}
	caName, err := certificate.Name(config.CAID)
	if err != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	mirrorName, err := certificate.Name(config.MirrorID)
	if err != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	if caSignature.Name != caName || mirrorSignature.Name != mirrorName ||
		cosign.Verify(config.CAPublic, caSignature, published.Origin,
			0, published.Size, published.Root) != nil ||
		cosign.Verify(config.MirrorPublic, mirrorSignature, published.Origin,
			0, published.Size, published.Root) != nil {
		return checkpoint.State{}, nil, ErrRemote
	}
	note, err := cosign.NoteText(published.Origin, published.Size, published.Root)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	caLine, err := cosign.NoteLine(caName, config.CAPublic.Bytes(),
		caSignature.Timestamp, caSignature.Bytes)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	mirrorLine, err := cosign.NoteLine(mirrorName, config.MirrorPublic.Bytes(),
		mirrorSignature.Timestamp, mirrorSignature.Bytes)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	output := make([]byte, 0, len(note)+1+len(caLine)+len(mirrorLine))
	output = append(output, note...)
	output = append(output, '\n')
	output = append(output, caLine...)
	output = append(output, mirrorLine...)
	return published, output, nil
}

type liveTileSource struct {
	journal   DistributionLog
	published uint64
}

func (source liveTileSource) Tile(level uint8, index uint64,
	width uint16,
) ([]byte, error) {
	if nilDistributionStore(source.journal) || level > 5 || width == 0 || width > 256 {
		return nil, errInput
	}
	span := uint64(1) << (8 * level)
	if index > (^uint64(0)/256)/span {
		return nil, errInput
	}
	base := index * 256 * span
	end := base + uint64(width)*span
	if end < base || end > source.published {
		return nil, errInput
	}
	if width != 256 {
		_, checkpointEnd, err := source.journal.PublicationInterval(end - 1)
		if err != nil || checkpointEnd/span != index*256+uint64(width) {
			return nil, errInput
		}
	}
	data := make([]byte, 0, int(width)*sha256.Size)
	for offset := uint16(0); offset < width; offset++ {
		start := base + uint64(offset)*span
		hash, err := source.journal.RangeHash(start, start+span)
		if err != nil {
			return nil, err
		}
		data = append(data, hash[:]...)
	}
	return data, nil
}

func (source liveTileSource) EntryBundleLimited(index uint64, width uint16,
	maxBytes int,
) ([]byte, error) {
	if nilDistributionStore(source.journal) || width == 0 || width > 256 ||
		index > ^uint64(0)/256 || maxBytes <= 0 {
		return nil, errInput
	}
	base := index * 256
	end := base + uint64(width)
	if end < base || end > source.published {
		return nil, errInput
	}
	if width != 256 {
		_, checkpointEnd, err := source.journal.PublicationInterval(end - 1)
		if err != nil || checkpointEnd != end {
			return nil, errInput
		}
	}
	data := make([]byte, 0, min(int(width)*128, maxBytes))
	for entryIndex := base; entryIndex < end; entryIndex++ {
		entry, err := source.journal.Entry(entryIndex)
		if err != nil || len(entry) == 0 || len(entry) > 65535 ||
			len(entry)+2 > maxBytes-len(data) {
			return nil, errInput
		}
		data = binary.BigEndian.AppendUint16(data, uint16(len(entry)))
		data = append(data, entry...)
	}
	return data, nil
}
