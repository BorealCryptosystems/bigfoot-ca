// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package transport contains private, versioned MTC interservice RPC. These
// endpoints are not C2SP distribution or mirror submission endpoints.
package transport

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

const rpcVersion = 1

var errInput = errors.New("mtc rpc: invalid request")

type Limits struct {
	MaxBodyBytes         int64
	MaxConcurrent        int
	MaxMonitorConcurrent int
}

// RoleFingerprints keeps the guard and mirror principals distinct even when
// their handlers run in different processes.
type RoleFingerprints struct {
	Guard  [32]byte
	Mirror [32]byte
}

func (r RoleFingerprints) valid() bool {
	return r.Guard != [32]byte{} && r.Mirror != [32]byte{} &&
		r.Guard != r.Mirror
}

func (l Limits) valid() bool {
	return l.MaxBodyBytes > 0 && l.MaxBodyBytes < 1<<63-1 &&
		l.MaxConcurrent > 0 && l.MaxMonitorConcurrent >= 0
}

type admission struct {
	fingerprint      [32]byte
	limits           Limits
	writeSemaphore   chan struct{}
	monitorSemaphore chan struct{}
}

func newAdmission(fingerprint [32]byte, limits Limits) (*admission, error) {
	if fingerprint == [32]byte{} || !limits.valid() {
		return nil, errInput
	}
	monitorLimit := limits.MaxMonitorConcurrent
	if monitorLimit == 0 {
		monitorLimit = limits.MaxConcurrent
	}
	return &admission{
		fingerprint:      fingerprint,
		limits:           limits,
		writeSemaphore:   make(chan struct{}, limits.MaxConcurrent),
		monitorSemaphore: make(chan struct{}, monitorLimit),
	}, nil
}

func (a *admission) enter(w http.ResponseWriter, r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.PeerCertificates) == 0 ||
		sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != a.fingerprint {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	select {
	case a.writeSemaphore <- struct{}{}:
		return true
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return false
	}
}

func (a *admission) leave() { <-a.writeSemaphore }

func (a *admission) decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Method != http.MethodPost ||
		!strings.EqualFold(r.Header.Get("Content-Type"), "application/json") ||
		r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.limits.MaxBodyBytes)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeDecodeError(w, err)
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeDecodeError(w, err)
		return false
	}
	return true
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid request", http.StatusBadRequest)
}

func writeJSON(w http.ResponseWriter, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "response unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		slog.Error("mtc rpc response write failed", "error", err)
	}
}
