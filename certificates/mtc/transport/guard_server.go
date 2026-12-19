// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type reserveRequest struct {
	Version   int
	ID        [32]byte
	Candidate checkpoint.Candidate
	Proof     []merkle.Hash
}

type idRequest struct {
	Version int
	ID      [32]byte
}

type reservationResponse struct {
	Version     int
	Found       bool
	Reservation guard.Reservation
}

// NewGuardHandler exposes only the configured CA certificate as a guard
// principal. The caller must serve it with verified client certificates and
// configured read, write and idle deadlines on an HTTPS server.
func NewGuardHandler(store *guard.Store, roles RoleFingerprints,
	limits Limits,
) (http.Handler, error) {
	if store == nil || !roles.valid() {
		return nil, errInput
	}
	if fenced, err := store.FencedProtocol(); err != nil {
		return nil, err
	} else if fenced {
		return nil, errInput
	}
	a, err := newAdmission(roles.Guard, limits)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/mtc/guard/reserve", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request reserveRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		reservation, err := store.Reserve(request.ID, request.Candidate, request.Proof)
		if err != nil {
			if errors.Is(err, guard.ErrCapacity) {
				slog.Error("mtc guard capacity reached", "origin", request.Candidate.Origin)
			}
			writeGuardError(w, err)
			return
		}
		writeJSON(w, reservationResponse{Version: rpcVersion, Found: true, Reservation: reservation})
	})
	mux.HandleFunc("POST /internal/mtc/guard/lookup", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request idRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		reservation, found, err := store.Lookup(request.ID)
		if err != nil {
			writeGuardError(w, err)
			return
		}
		writeJSON(w, reservationResponse{Version: rpcVersion, Found: found, Reservation: reservation})
	})
	mux.HandleFunc("GET /internal/mtc/guard/latest", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		reservation, found, err := store.Latest()
		if err != nil {
			writeGuardError(w, err)
			return
		}
		writeJSON(w, reservationResponse{Version: rpcVersion, Found: found, Reservation: reservation})
	})
	mux.HandleFunc("POST /internal/mtc/guard/confirm", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request idRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		if err := store.Confirm(request.ID); err != nil {
			writeGuardError(w, err)
			return
		}
		writeJSON(w, struct{ Version int }{Version: rpcVersion})
	})
	return mux, nil
}

func writeGuardError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, checkpoint.ErrInvalid):
		http.Error(w, "invalid checkpoint", http.StatusBadRequest)
	case errors.Is(err, guard.ErrConflict):
		http.Error(w, "conflicting checkpoint", http.StatusConflict)
	case errors.Is(err, guard.ErrCapacity):
		http.Error(w, "guard capacity reached", http.StatusInsufficientStorage)
	default:
		http.Error(w, "guard unavailable", http.StatusInternalServerError)
	}
}
