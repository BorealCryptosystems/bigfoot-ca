// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

// newMTCFamilyDistributionServer shares admission across all journal numbers.
// Selection borrows the existing stores and pinned clients. No GET creates a
// journal, signs a checkpoint, contacts a cosigner or advances the catalogue.
func newMTCFamilyDistributionServer(ctx context.Context, family *mtcFamilyRuntime,
	options mtcDistributionOptions, health ...func() error,
) (*server.Server, error) {
	first, configured, err := family.forNumber(ctx, 1)
	if err != nil {
		return nil, err
	}
	// Reuse the single-journal listener's TLS, identity and resource checks.
	// JournalRuntime only holds borrowed wrappers; this conversion neither
	// transfers store ownership nor creates a background worker.
	listener, err := newMTCDistributionServerWithCheckpoint(&runtime.Runtime{
		Journal: first.Journal, View: first.View,
	}, configured.Runtime, options, family.confirmedCheckpoint(1), health...)
	if err != nil {
		return nil, err
	}
	readers := make(map[[32]byte]struct{}, len(options.readers))
	for _, reader := range options.readers {
		readers[reader] = struct{}{}
	}
	readersCopy := append([][32]byte(nil), options.readers...)
	admission := make(chan struct{}, options.limits.MaxConcurrent)
	listener.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Authenticate before touching the selected journal or allocating its
		// wrappers. The inner handler repeats the same check defensively.
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if _, allowed := readers[sha256.Sum256(r.TLS.PeerCertificates[0].Raw)]; !allowed {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		select {
		case admission <- struct{}{}:
			defer func() { <-admission }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if len(health) != 0 && health[0] != nil && health[0]() != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "MTC distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		number, ok := mtcDistributionLogNumber(r, family.config.Last)
		if !ok {
			http.NotFound(w, r)
			return
		}
		opened, selected, err := family.forNumber(r.Context(), number)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		trust := selected.Runtime.Trust
		resources, err := (transport.PrivateDistribution{
			Journal: opened.Journal, View: opened.View,
			ConfirmedCheckpoint: family.confirmedCheckpoint(number),
			Mirror:              selected.Runtime.Mirror.(transport.MirrorClient),
			CAID:                trust.CAID, MirrorID: trust.MirrorID,
			LogNumber: number, CAPublic: trust.CAPublic, MirrorPublic: trust.MirrorPublic,
			Readers: readersCopy, Limits: options.limits,
		}).Handler()
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
			return
		}
		resources.ServeHTTP(w, r)
	})
	return listener, nil
}

// Parse the decimal journal number before accessing storage. Zero, aliases,
// escaped paths, empty resources and numbers outside the configured range
// cannot select a journal. A valid future number is still refused by the store.
func mtcDistributionLogNumber(r *http.Request, last uint16) (uint16, bool) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
		r.URL.EscapedPath() != r.URL.Path || path.Clean(r.URL.Path) != r.URL.Path ||
		!strings.HasPrefix(r.URL.Path, "/") {
		return 0, false
	}
	numberText, resource, found := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !found || resource == "" || len(numberText) > 5 {
		return 0, false
	}
	number, err := strconv.ParseUint(numberText, 10, 16)
	if err != nil || number == 0 || number > uint64(last) ||
		strconv.FormatUint(number, 10) != numberText {
		return 0, false
	}
	return uint16(number), true
}

// The caller has already checked catalog membership. This observation keeps
// the journal origin fixed and grants neither publication nor signing rights.
func (f *mtcFamilyRuntime) confirmedCheckpoint(number uint16) func() (checkpoint.State, bool, error) {
	if f.fenced == nil {
		return nil
	}
	return func() (checkpoint.State, bool, error) {
		origin, err := certificate.LogOrigin(f.config.CAID, number)
		if err != nil {
			return checkpoint.State{}, false, err
		}
		record, found, err := f.owner.ReadMTCSQLConfirmedCheckpointForOrigin(authorityRoleTable, origin)
		return checkpoint.State{Origin: record.Origin, Size: record.Size, Root: record.Root}, found, err
	}
}
