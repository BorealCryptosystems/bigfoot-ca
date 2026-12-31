// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"net/http"
	"strconv"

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
	return newMirrorHandler(func(*http.Request) (mirrorOperations, error) { return replica, nil }, roles, limits, "/internal/mtc/mirror")
}

type mirrorOperations interface {
	State() (checkpoint.State, error)
	LatestSignature() (checkpoint.State, cosign.Signature, bool, error)
	Apply(checkpoint.Candidate, []ledger.Record, []merkle.Hash, cosign.Signature) (cosign.Signature, error)
	SignSubtree(checkpoint.State, cosign.Signature, uint64, uint64, merkle.Hash, []merkle.Hash) (cosign.Signature, error)
	RefreshLocalCheckpoint(context.Context, checkpoint.State, cosign.Signature) (cosign.Signature, error)
}

// NewMirrorFamilyHandler selects a configured log after the same shared
// mTLS admission as a single-log mirror. Reads never create a future log.
func NewMirrorFamilyHandler(family *mirror.Family, roles RoleFingerprints, limits Limits) (http.Handler, error) {
	if family == nil || !roles.valid() {
		return nil, errInput
	}
	fenced, err := family.FencedProtocol()
	if err != nil {
		return nil, err
	}
	if fenced {
		return nil, errInput
	}
	return newMirrorHandler(func(r *http.Request) (mirrorOperations, error) {
		raw := r.PathValue("logNumber")
		number, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != raw {
			return nil, checkpoint.ErrInvalid
		}
		return family.Log(uint16(number))
	}, roles, limits, "/internal/mtc/mirror/{logNumber}")
}

func newMirrorHandler(resolve func(*http.Request) (mirrorOperations, error), roles RoleFingerprints,
	limits Limits, prefix string,
) (http.Handler, error) {
	a, err := newAdmission(roles.Mirror, limits)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+prefix+"/public/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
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
	mux.HandleFunc("GET "+prefix+"/state", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
		state, err := replica.State()
		if err != nil {
			http.Error(w, "mirror unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, stateResponse{Version: rpcVersion, State: state})
	})
	mux.HandleFunc("GET "+prefix+"/latest", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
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
	mux.HandleFunc("POST "+prefix+"/apply", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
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
	mux.HandleFunc("POST "+prefix+"/subtree", func(w http.ResponseWriter, r *http.Request) {
		if !a.enter(w, r) {
			return
		}
		defer a.leave()
		replica, err := resolve(r)
		if err != nil {
			writeMirrorError(w, err)
			return
		}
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
			writeMirrorSubmissionError(w, err, "subtree unavailable")
			return
		}
		writeJSON(w, signatureResponse{
			Version: rpcVersion, State: request.Reference,
			Signature: signature, Found: true,
		})
	})
	return mux, nil
}

// Only a rejected request may be reported as an invalid proof or package.
// Local integrity and storage failures reveal no driver details.
func writeMirrorSubmissionError(w http.ResponseWriter, err error, refusal string) {
	if errors.Is(err, mirror.ErrReplica) && !errors.Is(err, ledger.ErrCorrupt) {
		http.Error(w, refusal, http.StatusUnprocessableEntity)
		return
	}
	http.Error(w, "mirror unavailable", http.StatusInternalServerError)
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
