// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type applyRequest struct {
	Version     int
	Candidate   checkpoint.Candidate
	Records     []ledger.Record
	Proof       []merkle.Hash
	CASignature cosign.Signature
}

type subtreeRequest struct {
	Version            int
	Reference          checkpoint.State
	ReferenceSignature cosign.Signature
	Start              uint64
	End                uint64
	Hash               merkle.Hash
	Proof              []merkle.Hash
}

type signatureResponse struct {
	Version   int
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

type stateResponse struct {
	Version int
	State   checkpoint.State
}

// NewMirrorHandler is a private mTLS coordination surface. It does not claim
// to implement the C2SP add-checkpoint/add-entries protocol.
func NewMirrorHandler(replica *mirror.Replica, roles RoleFingerprints,
	limits Limits,
) (http.Handler, error) {
	if replica == nil || !roles.valid() {
		return nil, errInput
	}
	if fenced, err := replica.FencedProtocol(); err != nil {
		return nil, err
	} else if fenced {
		return nil, errInput
	}
	a, err := newAdmission(roles.Mirror, limits)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+localRefreshPath, func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request localRefreshRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion || request.State.Validate() != nil || request.State.Size == 0 {
			http.Error(w, "invalid checkpoint refresh", http.StatusBadRequest)
			return
		}
		signature, err := replica.RefreshLocalCheckpoint(r.Context(), request.State, request.CA)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
		writeJSON(w, signatureResponse{Version: rpcVersion, State: request.State, Signature: signature, Found: true})
	})
	mux.HandleFunc("GET /internal/mtc/mirror/state", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		state, err := replica.State()
		if err != nil {
			http.Error(w, "mirror unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, stateResponse{Version: rpcVersion, State: state})
	})
	mux.HandleFunc("GET /internal/mtc/mirror/latest", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		state, signature, found, err := replica.LatestSignature()
		if err != nil {
			http.Error(w, "mirror unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, signatureResponse{
			Version: rpcVersion, State: state,
			Signature: signature, Found: found,
		})
	})
	mux.HandleFunc("POST /internal/mtc/mirror/apply", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request applyRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion {
			http.Error(w, "unsupported version", http.StatusBadRequest)
			return
		}
		signature, err := replica.Apply(request.Candidate, request.Records,
			request.Proof, request.CASignature)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
		writeJSON(w, signatureResponse{
			Version: rpcVersion, State: request.Candidate.State,
			Signature: signature, Found: true,
		})
	})
	mux.HandleFunc("POST /internal/mtc/mirror/subtree", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		var request subtreeRequest
		if !a.decode(w, r, &request) {
			return
		}
		if request.Version != rpcVersion ||
			request.Reference.Validate() != nil ||
			!merkle.ValidSubtree(request.Start, request.End) ||
			request.Start == request.End {
			http.Error(w, "invalid subtree", http.StatusBadRequest)
			return
		}
		signature, err := replica.SignSubtree(request.Reference,
			request.ReferenceSignature, request.Start, request.End,
			request.Hash, request.Proof)
		if err != nil {
			http.Error(w, "subtree unavailable", http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, signatureResponse{
			Version: rpcVersion, State: request.Reference,
			Signature: signature, Found: true,
		})
	})
	return mux, nil
}

func writeMirrorError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, checkpoint.ErrInvalid),
		errors.Is(err, merkle.ErrEncoding), errors.Is(err, merkle.ErrLimit):
		http.Error(w, "invalid checkpoint", http.StatusBadRequest)
	case errors.Is(err, mirror.ErrReplica), errors.Is(err, ledger.ErrConflict):
		http.Error(w, "conflicting checkpoint", http.StatusConflict)
	case errors.Is(err, ledger.ErrLimit):
		http.Error(w, "mirror capacity reached", http.StatusInsufficientStorage)
	default:
		http.Error(w, "mirror unavailable", http.StatusInternalServerError)
	}
}
