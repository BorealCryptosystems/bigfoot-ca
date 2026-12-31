// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Only identical, currently admitted requests share work. Entries live for
// at most the lifetime of the producer request. The listener semaphore is
// shared across family members and bounds both waiters and producers.
type ldpObjects struct {
	mu      sync.Mutex
	pending map[ldp.ObjectRequest]*pendingLDP
}
type pendingLDP struct {
	done chan struct{}
	data []byte
	err  error
}

func (o *ldpObjects) common(ctx context.Context, req ldp.ObjectRequest, build func() ([]byte, error)) ([]byte, error) {
	return o.acquire(ctx, req, build, true)
}
func (o *ldpObjects) acquire(ctx context.Context, req ldp.ObjectRequest, build func() ([]byte, error), retry bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o.mu.Lock()
	if prior := o.pending[req]; prior != nil {
		o.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-prior.done:
			// A canceled initiating reader must not fail a live
			// independent acquisition. At most one bounded retry per
			// waiter, still coalesced and subject to its own deadline.
			if retry && ctx.Err() == nil && (errors.Is(prior.err, context.Canceled) || errors.Is(prior.err, context.DeadlineExceeded)) {
				return o.acquire(ctx, req, build, false)
			}
			return prior.data, prior.err
		}
	}
	if o.pending == nil {
		o.pending = make(map[ldp.ObjectRequest]*pendingLDP)
	}
	pending := &pendingLDP{done: make(chan struct{})}
	o.pending[req] = pending
	o.mu.Unlock()
	pending.data, pending.err = build()
	if ctx.Err() != nil {
		pending.data, pending.err = nil, ctx.Err()
	}
	o.mu.Lock()
	delete(o.pending, req)
	close(pending.done)
	o.mu.Unlock()
	return pending.data, pending.err
}

func ldpObject(ctx context.Context, req ldp.ObjectRequest, j *ledger.LDPStore, s ledger.LDPSelection, token []byte) ([]byte, error) {
	if req.Kind == "window" {
		return ldp.MarshalObjectV3(req, [64]byte{}, 0, s.Extended)
	}
	mask, status, err := j.LDPIndex(req.Block, s.State.Size, token)
	if err != nil {
		return nil, err
	}
	if req.Kind == "descriptor" {
		return ldp.MarshalObjectV3(req, mask, status, merkle.Partition{})
	}
	cuts, err := merkle.ArchiveCuts(req.Block, s.State.Size, 0, mask, req.Kind == "compact")
	if err != nil {
		return nil, err
	}
	p, err := j.LDPPartition(ctx, cuts, s.State)
	if err != nil {
		return nil, err
	}
	return ldp.MarshalObjectV3(req, mask, status, p)
}

func commonLDPRequest(r *http.Request) bool {
	if r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return false
	}
	for _, name := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Cookie", "Authorization", "Referer"} {
		if len(r.Header.Values(name)) != 0 {
			return false
		}
	}
	return true
}

func (p *PublicDistribution) serveLDPV3(w http.ResponseWriter, r *http.Request, resource string) {
	w.Header().Set("Cache-Control", "no-store")
	var q ldp.RequestV3
	var req ldp.ObjectRequest
	var err error
	if !commonLDPRequest(r) {
		err = errInput
	} else if resource == "ldp" {
		q, err = ldp.ParseRequestV3(r.URL.RawQuery)
	} else if r.URL.RawQuery == "" {
		req, err = ldp.ParseObjectPath(resource)
	} else {
		err = errInput
	}
	if err != nil {
		http.Error(w, "invalid LDP request", http.StatusBadRequest)
		return
	}
	j, openErr := ledger.OpenLDPStore(p.Source.Journal)
	if openErr != nil {
		http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
		return
	}
	if resource == "ldp" && !j.FencedCheckpointsReady() {
		if promoted := p.snapshot.Load(); promoted != nil && q.Subtree.End > promoted.state.Size {
			http.Error(w, ldp.ErrServerBehind.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	limit := p.LDPRequestTimeout
	if limit <= 0 || limit > p.MaxCheckpointAge {
		limit = p.MaxCheckpointAge
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	s, token, err := j.LDPSelection(ctx)
	var id [32]byte
	if err == nil && token != nil {
		id, err = p.authorizeLDP(j, s, time.Now().UTC())
	}
	if err == nil && token != nil && resource != "ldp" && req.Snapshot != id {
		s, err = j.PreviousLDP(s, token)
		if err == nil {
			id, err = p.authorizeLDP(j, s, time.Now().UTC())
		}
	}
	if err != nil || token == nil || resource != "ldp" && req.Snapshot != id {
		http.Error(w, "distribution unavailable", http.StatusServiceUnavailable)
		return
	}
	var data []byte
	if resource == "ldp" {
		data, err = p.ldpResponseV3(ctx, s, q, id)
	} else {
		data, err = p.common.common(ctx, req, func() ([]byte, error) { return ldpObject(ctx, req, j, s, token) })
	}
	if err == nil {
		err = j.CheckLDPSelection(token)
	}
	if err == nil {
		_, err = p.authorizeLDP(j, s, time.Now().UTC())
	}
	if err != nil || ctx.Err() != nil {
		if errors.Is(err, ldp.ErrServerBehind) {
			http.Error(w, ldp.ErrServerBehind.Error(), http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "resource unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}
