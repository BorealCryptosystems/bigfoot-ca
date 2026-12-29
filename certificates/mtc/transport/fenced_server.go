// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const fencedRPCVersion = 2

type fencedReserveRequest struct {
	Version   int
	Claim     effect.Claim
	ID        [32]byte
	Candidate checkpoint.Candidate
	Proof     []merkle.Hash
}

type fencedConfirmRequest struct {
	Version int
	Claim   effect.Claim
	ID      [32]byte
}

type fencedEffectLookupRequest struct {
	Version int
	ID      [32]byte
}

type fencedEffectLookupResponse struct {
	Version int
	Found   bool
	Result  effect.Result
}

type fencedVerifyCheckpointRequest struct {
	Version   int
	Candidate checkpoint.Candidate
}

type fencedVerifyCheckpointResponse struct {
	Version  int
	Verified bool
}

type fencedApplyRequest struct {
	Version     int
	Claim       effect.Claim
	Candidate   checkpoint.Candidate
	Records     []ledger.Record
	Proof       []merkle.Hash
	CASignature cosign.Signature
}

type fencedSubtreeRequest struct {
	Version            int
	Claim              effect.Claim
	Reference          checkpoint.State
	ReferenceSignature cosign.Signature
	Start              uint64
	End                uint64
	Hash               merkle.Hash
	Proof              []merkle.Hash
}

type fencedPublicPromotionRequest struct {
	Version int
	Claim   effect.Claim
	Proof   effect.PublicCheckpointProof
	Note    []byte
}

type fencedPublicPromotionResponse struct {
	Version    int
	Claim      effect.Claim
	Proof      effect.PublicCheckpointProof
	PromotedAt time.Time
	Result     []byte
}

type fencedPublicRestoreRequest struct {
	Refresh *confirmedRefresh `json:",omitempty"`
	Version int
	Proof   effect.PublicCheckpointProof
	Result  []byte
}

type fencedPublicRestoreResponse struct {
	Version  int
	Restored bool
}

type fencedPublicCurrentResponse struct {
	Version    int
	Found      bool
	Claim      effect.Claim
	Proof      effect.PublicCheckpointProof
	NoteDigest [32]byte
}

func writeFencedJSON(w http.ResponseWriter, response []byte) {
	if len(response) == 0 || len(response) > 16<<10 {
		http.Error(w, "response unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(response); err != nil {
		slog.Error("mtc fenced response write failed", "error", err)
	}
}

func writeFencedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, effect.ErrInvalid),
		errors.Is(err, checkpoint.ErrInvalid):
		http.Error(w, "invalid effect", http.StatusBadRequest)
	case errors.Is(err, effect.ErrConflict), errors.Is(err, effect.ErrUnresolved),
		errors.Is(err, guard.ErrConflict), errors.Is(err, mirror.ErrReplica):
		http.Error(w, "effect conflict or unresolved result", http.StatusConflict)
	case errors.Is(err, guard.ErrCapacity), errors.Is(err, ledger.ErrLimit):
		http.Error(w, "service capacity reached", http.StatusInsufficientStorage)
	default:
		http.Error(w, "effect unavailable", http.StatusInternalServerError)
	}
}

// NewFencedGuardHandler exposes only protocol v2. A SQL owner must never
// select the v1 handler, because v1 has no generation or durable effect ID.
func NewFencedGuardHandler(store *guard.Store, roles RoleFingerprints,
	limits Limits,
) (http.Handler, error) {
	if store == nil || !roles.valid() {
		return nil, errInput
	}
	handler, err := newFencedGuardHandler(func(*http.Request) (*guard.Store, error) { return store, nil },
		roles, limits, "/internal/mtc/v2/guard")
	if err != nil {
		return nil, err
	}
	if err := store.EnableFencedProtocol(); err != nil {
		return nil, err
	}
	return handler, nil
}

func newFencedGuardHandler(resolve func(*http.Request) (*guard.Store, error), roles RoleFingerprints,
	limits Limits, prefix string,
) (http.Handler, error) {
	a, err := newAdmission(roles.Guard, limits)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"/latest", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		store, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		reservation, found, err := store.Latest()
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, reservationResponse{
			Version: fencedRPCVersion, Found: found, Reservation: reservation,
		})
	})
	mux.HandleFunc("POST "+prefix+"/lookup", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		store, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedEffectLookupRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		reservation, found, err := store.Lookup(request.ID)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, reservationResponse{
			Version: fencedRPCVersion, Found: found, Reservation: reservation,
		})
	})
	mux.HandleFunc("POST "+prefix+"/reserve", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		store, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedReserveRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		response, err := store.ReserveFenced(request.Claim, request.ID,
			request.Candidate, request.Proof)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeFencedJSON(w, response)
	})
	mux.HandleFunc("POST "+prefix+"/confirm", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		store, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedConfirmRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		response, err := store.ConfirmFenced(request.Claim, request.ID)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeFencedJSON(w, response)
	})
	mux.HandleFunc("POST "+prefix+"/effect", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		store, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedEffectLookupRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		result, found, err := store.LookupEffect(request.ID)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, fencedEffectLookupResponse{
			Version: fencedRPCVersion, Found: found, Result: result,
		})
	})
	return mux, nil
}

// NewFencedMirrorHandler likewise omits every v1 mutation endpoint.
func NewFencedMirrorHandler(replica *mirror.Replica, roles RoleFingerprints,
	limits Limits, public ...*PublicMirrorDistribution,
) (http.Handler, error) {
	if replica == nil || !roles.valid() || len(public) > 1 ||
		len(public) == 1 && (public[0] == nil || public[0].Replica != replica) {
		return nil, errInput
	}
	var publication func(*http.Request) (fencedMirrorPublication, error)
	if len(public) == 1 {
		publication = func(*http.Request) (fencedMirrorPublication, error) { return public[0], nil }
	}
	handler, err := newFencedMirrorHandler(func(*http.Request) (fencedMirrorService, error) { return replica, nil },
		roles, limits, "/internal/mtc/v2/mirror", publication)
	if err != nil {
		return nil, err
	}
	if err := replica.EnableFencedProtocol(); err != nil {
		return nil, err
	}
	return handler, nil
}

func newFencedMirrorHandler(resolve func(*http.Request) (fencedMirrorService, error), roles RoleFingerprints,
	limits Limits, prefix string, publication func(*http.Request) (fencedMirrorPublication, error),
) (http.Handler, error) {
	a, err := newAdmission(roles.Mirror, limits)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"/state", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		state, err := replica.State()
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, stateResponse{Version: fencedRPCVersion, State: state})
	})
	mux.HandleFunc("GET "+prefix+"/latest", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		state, signature, found, err := replica.LatestSignature()
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, signatureResponse{
			Version: fencedRPCVersion, State: state,
			Signature: signature, Found: found,
		})
	})
	mux.HandleFunc("POST "+prefix+"/verify-checkpoint", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedVerifyCheckpointRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		if err := replica.VerifyPublicCandidate(request.Candidate); err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, fencedVerifyCheckpointResponse{
			Version:  fencedRPCVersion,
			Verified: true,
		})
	})
	mux.HandleFunc("POST "+prefix+"/apply", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedApplyRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		response, err := replica.ApplyFenced(request.Claim,
			request.Candidate, request.Records, request.Proof,
			request.CASignature)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeFencedJSON(w, response)
	})
	mux.HandleFunc("POST "+prefix+"/subtree", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedSubtreeRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		response, err := replica.SignSubtreeFenced(request.Claim,
			request.Reference, request.ReferenceSignature,
			request.Start, request.End, request.Hash, request.Proof)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeFencedJSON(w, response)
	})
	mux.HandleFunc("POST "+prefix+"/effect", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		var request fencedEffectLookupRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != fencedRPCVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		result, found, err := replica.LookupEffect(request.ID)
		if err != nil {
			writeFencedError(w, err)
			return
		}
		writeJSON(w, fencedEffectLookupResponse{
			Version: fencedRPCVersion, Found: found, Result: result,
		})
	})
	if publication != nil {
		mux.HandleFunc("POST "+prefix+"/public/refresh", func(w http.ResponseWriter, r *http.Request) {
			if !a.enter(w, r) {
				return
			}
			defer a.leave()
			replica, err := resolve(r)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			var request publicRefreshRequest
			if !a.decode(w, r, &request) {
				return
			}
			if request.Version != fencedRPCVersion {
				http.Error(w, "unsupported version", http.StatusBadRequest)
				return
			}
			response, err := replica.RefreshPublicCheckpoint(request.Refresh,
				request.Claim, request.CA)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			writeFencedJSON(w, response)
		})
		mux.HandleFunc("GET "+prefix+"/public/current", func(w http.ResponseWriter, r *http.Request) {
			if !a.enter(w, r) {
				return
			}
			defer a.leave()
			replica, err := resolve(r)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			stored, found, err := replica.PublicSnapshot()
			if err != nil {
				writeFencedError(w, err)
				return
			}
			response := fencedPublicCurrentResponse{
				Version: fencedRPCVersion,
				Found:   found,
			}
			if found {
				response.Claim = stored.Claim
				response.Proof = stored.Proof
				response.NoteDigest = sha256.Sum256(stored.Note)
			}
			writeJSON(w, response)
		})
		mux.HandleFunc("POST "+prefix+"/public/promote", func(w http.ResponseWriter, r *http.Request) {
			if !a.enter(w, r) {
				return
			}
			defer a.leave()
			public, err := publication(r)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			var request fencedPublicPromotionRequest
			if !a.decode(w, r, &request) {
				return
			}
			if request.Version != fencedRPCVersion {
				http.Error(w, "unsupported version", http.StatusBadRequest)
				return
			}
			stored, result, err := public.PromoteFenced(r.Context(),
				request.Claim, request.Proof, request.Note)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			response, err := json.Marshal(fencedPublicPromotionResponse{
				Version:    fencedRPCVersion,
				Claim:      stored.Claim,
				Proof:      stored.Proof,
				PromotedAt: stored.PromotedAt,
				Result:     result,
			})
			if err != nil {
				writeFencedError(w, err)
				return
			}
			writeFencedJSON(w, response)
		})
		mux.HandleFunc("POST "+prefix+"/public/restore", func(w http.ResponseWriter, r *http.Request) {
			if !a.enter(w, r) {
				return
			}
			defer a.leave()
			public, err := publication(r)
			if err != nil {
				writeFencedError(w, err)
				return
			}
			var request fencedPublicRestoreRequest
			if !a.decode(w, r, &request) {
				return
			}
			if request.Version != fencedRPCVersion {
				http.Error(w, "unsupported version", http.StatusBadRequest)
				return
			}
			if err := public.restoreFenced(r.Context(),
				request.Proof, request.Result, request.Refresh); err != nil {
				writeFencedError(w, err)
				return
			}
			writeJSON(w, fencedPublicRestoreResponse{
				Version:  fencedRPCVersion,
				Restored: true,
			})
		})
	}
	return mux, nil
}
